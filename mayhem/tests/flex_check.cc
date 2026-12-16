// Functional check for mayhem/test.sh, built with normal (non-fuzz) flags from
// the same upstream sources: parses a graph schema + bulk-load config, bulk
// loads the CSVs into a fresh data dir, reopens the fragment and prints what
// it contains. test.sh diffs this against a golden file.
//
// Usage: flex_check <graph.yaml> <bulk_load.yaml> <csv dir> <work dir>
#include <glog/logging.h>
#include <stdlib.h>

#include <filesystem>
#include <iostream>

#include "flex/storages/rt_mutable_graph/loader/loader_factory.h"
#include "flex/storages/rt_mutable_graph/loading_config.h"
#include "flex/storages/rt_mutable_graph/mutable_property_fragment.h"
#include "flex/storages/rt_mutable_graph/schema.h"

int main(int argc, char** argv) {
  if (argc != 5) {
    std::cerr << "usage: flex_check graph.yaml bulk_load.yaml csvdir workdir\n";
    return 2;
  }
  google::InitGoogleLogging(argv[0]);
  FLAGS_logtostderr = true;
  FLAGS_minloglevel = 2;
  setenv("FLEX_DATA_DIR", argv[3], 1);
  auto schema = gs::Schema::LoadFromYaml(argv[1]);
  if (!schema.ok()) {
    std::cout << "schema error: " << schema.status().error_message() << "\n";
    return 1;
  }
  const gs::Schema& s = schema.value();
  for (gs::label_t v = 0; v < s.vertex_label_num(); ++v) {
    std::cout << "vertex " << (int) v << " " << s.get_vertex_label_name(v)
              << " props=" << s.get_vertex_property_names(v).size() << "\n";
  }
  for (gs::label_t e = 0; e < s.edge_label_num(); ++e) {
    std::cout << "edge " << (int) e << " " << s.get_edge_label_name(e) << "\n";
  }
  auto cfg = gs::LoadingConfig::ParseFromYamlFile(s, argv[2]);
  if (!cfg.ok()) {
    std::cout << "config error: " << cfg.status().error_message() << "\n";
    return 1;
  }
  cfg.value().SetParallelism(1);
  std::string work = argv[4];
  std::filesystem::remove_all(work);
  std::filesystem::create_directories(work);
  gs::LoaderFactory::Init();
  auto loader = gs::LoaderFactory::CreateFragmentLoader(work, s, cfg.value());
  auto res = loader->LoadFragment();
  if (!res.ok()) {
    std::cout << "load error: " << res.status().error_message() << "\n";
    return 1;
  }
  gs::MutablePropertyFragment frag;
  frag.Open(work, 0);
  for (gs::label_t v = 0; v < s.vertex_label_num(); ++v) {
    std::cout << s.get_vertex_label_name(v) << " count=" << frag.vertex_num(v)
              << "\n";
    auto names = s.get_vertex_property_names(v);
    for (gs::vid_t lid = 0; lid < frag.vertex_num(v); ++lid) {
      std::cout << "  " << frag.get_oid(v, lid).to_string();
      for (auto& n : names) {
        auto col = frag.get_vertex_property_column(v, n);
        if (col) std::cout << " " << n << "=" << col->get(lid).to_string();
      }
      std::cout << "\n";
    }
  }
  for (gs::label_t src = 0; src < s.vertex_label_num(); ++src)
    for (gs::label_t dst = 0; dst < s.vertex_label_num(); ++dst)
      for (gs::label_t e = 0; e < s.edge_label_num(); ++e)
        if (s.exist(src, dst, e))
          std::cout << s.get_vertex_label_name(src) << "-"
                    << s.get_edge_label_name(e) << "->"
                    << s.get_vertex_label_name(dst)
                    << " edges=" << frag.edge_num(src, e, dst) << "\n";
  std::filesystem::remove_all(work);
  return 0;
}
