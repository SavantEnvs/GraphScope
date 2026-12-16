// Fuzzes the parsing stage of WAL replay at GraphDB::Open
// (flex/engines/graph_db/database/graph_db.cc:491:
// WalParserFactory::CreateWalParser(wal_uri) -> LocalWalParser::open, which
// mmaps every file in the WAL directory and splits it into WalHeader-framed
// records). The input is the single WAL file wal/thread_0_0.wal, the name
// LocalWalWriter gives thread 0's log. After parsing, the harness walks the
// parsed units the way GraphDB::ingestWals does: every update unit, then every
// insert unit in [1, last_ts], reading each unit's bytes.
#include <cstdint>
#include <string>

#include "flex/engines/graph_db/database/wal/wal.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  return 0;
}

static volatile uint8_t sink;

static void Touch(const char* p, size_t n) {
  uint8_t acc = 0;
  for (size_t i = 0; i < n; ++i) acc ^= (uint8_t) p[i];
  sink = acc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzz::ScratchDir dir;
  std::string wal = dir.path + "/wal";
  std::filesystem::create_directory(wal);
  dir.Write("wal/thread_0_0.wal",
            std::string(reinterpret_cast<const char*>(data), size));

  auto parser = gs::WalParserFactory::CreateWalParser("file://" + wal);
  for (const auto& u : parser->get_update_wals()) Touch(u.ptr, u.size);
  for (uint32_t ts = 1; ts <= parser->last_ts(); ++ts) {
    const auto& u = parser->get_insert_wal(ts);
    Touch(u.ptr, u.size);
  }
  return 0;
}
