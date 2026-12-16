// Fuzzes the graph schema YAML parser (gs::Schema::LoadFromYaml), the entry the
// bulk loader and the Interactive server use for a user-supplied graph.yaml.
#include <cstdint>
#include <string>

#include "flex/storages/rt_mutable_graph/schema.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzz::ScratchDir dir;
  std::string path =
      dir.Write("graph.yaml", std::string((const char*) data, size));
  try {
    auto res = gs::Schema::LoadFromYaml(path);
    if (!res.ok()) return 0;
    const gs::Schema& schema = res.value();
    size_t n = 0;
    for (gs::label_t v = 0; v < schema.vertex_label_num(); ++v) {
      n += schema.get_vertex_label_name(v).size();
      n += schema.get_vertex_property_names(v).size();
      n += schema.get_vertex_properties(v).size();
      n += schema.get_vertex_primary_key(v).size();
    }
    for (gs::label_t e = 0; e < schema.edge_label_num(); ++e) {
      n += schema.get_edge_label_name(e).size();
    }
    (void) n;
  } catch (const YAML::Exception&) {
    // yaml-cpp reports malformed/mistyped YAML by throwing; the server
    // catches and rejects such configs.
  }
  return 0;
}
