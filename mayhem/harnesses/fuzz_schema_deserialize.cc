// Fuzzes the stored-graph schema open: MutablePropertyFragment::Open ->
// loadSchema (flex/storages/rt_mutable_graph/mutable_property_fragment.cc:47),
// which reads <data_dir>/.../schema through grape::LocalIOAdaptor and calls
// Schema::Deserialize (schema.cc:422). This is the first thing GraphDB::Open
// reads from a snapshot directory. The input is the schema file.
#include <cstdint>
#include <memory>
#include <string>

#include "flex/storages/rt_mutable_graph/schema.h"
#include "fuzz_common.h"
#include "grape/io/local_io_adaptor.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Schema::Serialize always writes three archives (vertex label indexer, edge
  // label indexer, properties), each framed by LocalIOAdaptor::WriteArchive as
  // a size_t length + bytes, and Deserialize CHECK()s each ReadArchive. A file
  // shorter than the three length fields is not a schema file by that format.
  if (size < 3 * sizeof(size_t)) return -1;
  fuzz::ScratchDir dir;
  std::string path = dir.Write(
      "schema", std::string(reinterpret_cast<const char*>(data), size));

  // Same three calls as MutablePropertyFragment::loadSchema.
  auto io_adaptor = std::unique_ptr<grape::LocalIOAdaptor>(
      new grape::LocalIOAdaptor(path));
  io_adaptor->Open();
  gs::Schema schema;
  schema.Deserialize(io_adaptor);
  return 0;
}
