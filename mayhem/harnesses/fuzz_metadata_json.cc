// Fuzzes the Interactive admin metadata JSON parsers (graph / plugin / job
// metadata and the create/update requests the admin HTTP API receives).
// First byte selects the type, the rest is the JSON text.
#include <cstdint>
#include <string>

#include "flex/storages/metadata/graph_meta_store.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  std::string json((const char*) data + 1, size - 1);
  std::string out;
  switch (data[0] % 7) {
  case 0:
    out = gs::GraphMeta::FromJson(json).ToJson();
    break;
  case 1:
    out = gs::PluginMeta::FromJson(json).ToJson();
    break;
  case 2:
    out = gs::JobMeta::FromJson(json).ToJson();
    break;
  case 3: {
    auto r = gs::CreateGraphMetaRequest::FromJson(json);
    if (r.ok()) out = r.value().ToString();
    break;
  }
  case 4:
    out = gs::CreatePluginMetaRequest::FromJson(json).ToString();
    break;
  case 5:
    out = gs::UpdatePluginMetaRequest::FromJson(json).ToString();
    break;
  case 6: {
    auto r = gs::GraphStatistics::FromJson(json);
    if (r.ok()) out = r.value().ToJson();
    break;
  }
  }
  (void) out;
  return 0;
}
