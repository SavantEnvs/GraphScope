#!/usr/bin/env bash
# Builds the GraphScope Interactive (flex) storage/loader/metadata code twice
# from the upstream sources: once instrumented (ASan+UBSan+SanCov, DWARF 3) for
# the fuzz harnesses, once with normal flags for the functional check that
# mayhem/test.sh runs. Re-runnable and offline: every dependency is either an
# apt package or prebuilt under /opt/toolchains/deps by the Dockerfile.
set -euo pipefail

: "${SRC:=/mayhem}"
: "${CC:=clang}"
: "${CXX:=clang++}"
SANITIZER_FLAGS=${SANITIZER_FLAGS-"-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g"}
: "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS:=}"
: "${ARROW_HOME:=/opt/toolchains/deps/arrow-15.0.2}"
: "${GRAPE_HOME:=/opt/toolchains/deps/libgrape-lite-0.3.2}"
[ -z "${SOURCE_DATE_EPOCH:-}" ] && unset SOURCE_DATE_EPOCH

cd "$SRC"
B="$SRC/mayhem/build"
GEN="$B/gen"
mkdir -p "$GEN/flex/utils/error_pb" "$B/fuzz" "$B/test"

# Generated protobuf for the error codes (flex/utils/CMakeLists.txt does the same).
protoc -I proto/error --cpp_out="$GEN/flex/utils/error_pb" proto/error/interactive.proto

# flex_utils + flex_rt_mutable_graph, exactly the globs upstream's CMake uses
# (minus the OSS / ODPS sources that are off by default).
SRCS=$(find flex/utils flex/storages/rt_mutable_graph -name '*.cc' \
         ! -name oss_storage.cc ! -name odps_fragment_loader.cc | sort)
# + the WAL parser GraphDB::Open replays the log with (flex_graph_db's database/wal/,
# which needs nothing from the rest of flex_graph_db).
SRCS="$SRCS flex/storages/metadata/graph_meta_store.cc $GEN/flex/utils/error_pb/interactive.pb.cc"
SRCS="$SRCS flex/engines/graph_db/database/wal/wal.cc flex/engines/graph_db/database/wal/local_wal_parser.cc"

INC="-I$SRC -I$GEN -I$SRC/flex/utils -I$GEN/flex/utils -I$ARROW_HOME/include -I$GRAPE_HOME/include -I$GRAPE_HOME/include/thirdparty"
# -include cstdint: app_utils.h uses uint8_t without <cstdint> (GCC pulls it in transitively, clang does not).
DEFS="-DRAPIDJSON_HAS_STDSTRING=1 -DBOOST_BIND_GLOBAL_PLACEHOLDERS -include cstdint"
LIBS="$GRAPE_HOME/lib/libgrape-lite.a $ARROW_HOME/lib/libarrow.a -lyaml-cpp -lglog -lgflags -lprotobuf -lboost_filesystem -lpthread -ldl"

# compile <outdir> <flags...>: one object per source, via a generated Makefile with
# compiler-emitted header dependencies, so a re-run on a built tree only
# recompiles what changed.
compile() {
  local out="$1"; shift
  local mk="$out/objs.mk" objs=""
  # flags changed since the last build (e.g. another SANITIZER_FLAGS): start over
  if [ "$(cat "$out/flags" 2>/dev/null)" != "$CXX $* $DEFS $INC" ]; then
    rm -f "$out"/*.o "$out"/*.d
    echo "$CXX $* $DEFS $INC" > "$out/flags"
  fi
  : > "$mk.tmp"
  for f in $SRCS; do
    local o="$out/$(echo "$f" | sed 's#^/##; s#/#_#g').o"
    objs="$objs $o"
    printf '%s: %s\n\t$(CXX) -std=c++17 -fPIC $(FLAGS) $(DEFS) $(INC) -MMD -MP -c %s -o $@\n-include %s\n' \
      "$o" "$f" "$f" "${o%.o}.d" >> "$mk.tmp"
  done
  printf 'all:%s\n' "$objs" | cat - "$mk.tmp" > "$mk"; rm -f "$mk.tmp"
  make -s -j"$MAYHEM_JOBS" -f "$mk" all CXX="$CXX" FLAGS="$*" DEFS="$DEFS" INC="$INC"
}

# 1) normal-flags build for the functional check (test.sh runs it)
compile "$B/test" -O1 $COVERAGE_FLAGS
$CXX -std=c++17 -O1 $COVERAGE_FLAGS $DEFS $INC mayhem/tests/flex_check.cc "$B"/test/*.o $LIBS -o "$B/flex_check"

# 2) instrumented build for the fuzzers
# -fno-sanitize=pointer-overflow: Debian's rapidjson 1.1.0 (internal/stack.h:117)
# offsets a null stack pointer on every Parse(); benign, and it fires on every
# input of every JSON-reading path.
# -fno-sanitize=alignment: the on-disk formats are packed byte streams read with
# unaligned loads by design -- grape::OutArchive (out_archive.h:145, every
# Schema/indexer Deserialize) and the WAL record framing (local_wal_parser.cc:62,
# records follow each other with no padding). Both fire on valid files
# (a serialized modern_graph schema; any WAL with an odd-length record) and are
# benign on x86-64. The rest of UBSan and ASan stay halting.
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS -fno-sanitize=pointer-overflow,alignment $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
compile "$B/fuzz" $FUZZ_FLAGS
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

for h in fuzz_schema_yaml fuzz_loading_config fuzz_bulk_load_csv fuzz_metadata_json \
         fuzz_wal_parser fuzz_schema_deserialize; do
  $CXX -std=c++17 $FUZZ_FLAGS $DEFS $INC -c "mayhem/harnesses/$h.cc" -o "$B/$h.o"
  $CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE "$B/$h.o" "$B"/fuzz/*.o "$B/lsan_off.o" $LIBS -o "$SRC/$h"
  $CXX $FUZZ_FLAGS "$B/$h.o" "$B"/fuzz/*.o "$B/lsan_off.o" "$B/standalone_main.o" $LIBS -o "$SRC/$h-standalone"
done

# fuzz_crud_json: upstream's flex/engines/graph_db/database/graph_db_operations.cc
# (the CRUD HTTP API's request parsing). Its storage half calls GraphDBSession and
# the transaction classes, which live in flex_graph_db with the GIE runtime and are
# not built here; the harness only reaches the parse/validate half
# (inputVertex/inputEdge), so the object is built with per-function sections and
# lld drops the unreferenced storage functions (--gc-sections) instead of leaving
# their references undefined. Its headers reach grape's MPI headers (openmpi-dev).
OPS_INC="$INC -I$SRC/flex -I/usr/lib/x86_64-linux-gnu/openmpi/include"
$CXX -std=c++17 $FUZZ_FLAGS -ffunction-sections -fdata-sections $DEFS $OPS_INC \
  -c flex/engines/graph_db/database/graph_db_operations.cc -o "$B/graph_db_operations.o"
$CXX -std=c++17 $FUZZ_FLAGS $DEFS $OPS_INC -c mayhem/harnesses/fuzz_crud_json.cc -o "$B/fuzz_crud_json.o"
CRUD_OBJS="$B/fuzz_crud_json.o $B/graph_db_operations.o $B/fuzz/*.o $B/lsan_off.o"
$CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE -fuse-ld=lld -Wl,--gc-sections $CRUD_OBJS $LIBS -o "$SRC/fuzz_crud_json"
$CXX $FUZZ_FLAGS -fuse-ld=lld -Wl,--gc-sections $CRUD_OBJS "$B/standalone_main.o" $LIBS -o "$SRC/fuzz_crud_json-standalone"
echo "build.sh: done"
