// Fuzzes the bulk-load configuration parser (gs::LoadingConfig::ParseFromYamlFile)
// against a fixed graph schema, as flex/bin/bulk_loader.cc does.
#include <cstdint>
#include <string>

#include "flex/storages/rt_mutable_graph/loading_config.h"
#include "flex/storages/rt_mutable_graph/schema.h"
#include "fuzz_common.h"

static gs::Schema* g_schema = nullptr;

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  fuzz::ScratchDir dir;
  auto res = gs::Schema::LoadFromYaml(dir.Write("graph.yaml", fuzz::kSchemaYaml));
  if (!res.ok()) abort();
  g_schema = new gs::Schema(res.value());
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  fuzz::ScratchDir dir;
  // Input files referenced by the config are looked up relative to
  // data_source.location; give the common names something to find.
  dir.Write("person.csv", "id|name|age\n1|marko|29\n");
  dir.Write("software.csv", "id|lang\nlop|java\n");
  std::string path =
      dir.Write("bulk_load.yaml", std::string((const char*) data, size));
  try {
    auto res = gs::LoadingConfig::ParseFromYamlFile(*g_schema, path);
    if (!res.ok()) return 0;
    const auto& cfg = res.value();
    size_t n = cfg.GetVertexLoadingMeta().size() + cfg.GetEdgeLoadingMeta().size();
    n += cfg.GetFormat().size() + cfg.GetScheme().size();
    (void) n;
  } catch (const YAML::Exception&) {
  }
  return 0;
}
