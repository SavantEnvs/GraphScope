// Fuzzes the bulk loader on CSV source data: what flex/bin/bulk_loader.cc does
// (Schema::LoadFromYaml -> LoadingConfig::ParseFromYamlFile ->
// LoaderFactory::CreateFragmentLoader -> LoadFragment), with fixed schema and
// load config and the four CSV files taken from the fuzz input.
//
// Input: up to four CSV files separated by NUL bytes, in this order:
//   person.csv (id|name|age), software.csv (id|lang),
//   knows.csv (person.id|person.id|weight), created.csv (person.id|software.id|note)
// Missing parts are empty files (header-less, no rows).
#include <cstdint>
#include <string>
#include <vector>

#include "flex/storages/rt_mutable_graph/loader/loader_factory.h"
#include "flex/storages/rt_mutable_graph/loading_config.h"
#include "flex/storages/rt_mutable_graph/schema.h"
#include "fuzz_common.h"

static const char kBulkLoadYaml[] = R"(graph: modern_graph
loading_config:
  data_source:
    scheme: file
    location: @LOCATION@
  import_option: init
  format:
    type: csv
    metadata:
      delimiter: "|"
      header_row: true
      quoting: false
      quote_char: '"'
      double_quote: true
      escape_char: '\'
      escaping: false
      block_size: 4MB
      batch_reader: false
vertex_mappings:
  - type_name: person
    inputs:
      - person.csv
    column_mappings:
      - column:
          index: 0
        property: id
      - column:
          index: 1
        property: name
      - column:
          index: 2
        property: age
  - type_name: software
    inputs:
      - software.csv
    column_mappings:
      - column:
          index: 0
        property: id
      - column:
          index: 1
        property: lang
edge_mappings:
  - type_triplet:
      edge: knows
      source_vertex: person
      destination_vertex: person
    inputs:
      - knows.csv
    source_vertex_mappings:
      - column:
          index: 0
    destination_vertex_mappings:
      - column:
          index: 1
    column_mappings:
      - column:
          index: 2
        property: weight
  - type_triplet:
      edge: created
      source_vertex: person
      destination_vertex: software
    inputs:
      - created.csv
    source_vertex_mappings:
      - column:
          index: 0
    destination_vertex_mappings:
      - column:
          index: 1
    column_mappings:
      - column:
          index: 2
        property: note
)";

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  gs::LoaderFactory::Init();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::vector<std::string> parts(4);
  size_t idx = 0;
  for (size_t i = 0; i < size; ++i) {
    if (data[i] == 0) {
      if (++idx == parts.size()) break;
      continue;
    }
    parts[idx].push_back((char) data[i]);
  }

  // The load config sets header_row: true, so every source file must at least
  // carry a header line (csv_fragment_loader.cc read_header() LOG(FATAL)s on an
  // empty file by contract); reject inputs that leave a file empty.
  for (const auto& p : parts)
    if (p.empty()) return -1;

  fuzz::ScratchDir dir;
  dir.Write("person.csv", parts[0]);
  dir.Write("software.csv", parts[1]);
  dir.Write("knows.csv", parts[2]);
  dir.Write("created.csv", parts[3]);
  std::string schema_path = dir.Write("graph.yaml", fuzz::kSchemaYaml);
  std::string yaml = kBulkLoadYaml;
  yaml.replace(yaml.find("@LOCATION@"), 10, dir.path);
  std::string load_path = dir.Write("bulk_load.yaml", yaml);

  auto schema = gs::Schema::LoadFromYaml(schema_path);
  if (!schema.ok()) abort();  // fixed input: must parse
  auto cfg = gs::LoadingConfig::ParseFromYamlFile(schema.value(), load_path);
  if (!cfg.ok()) abort();  // fixed input: must parse
  cfg.value().SetParallelism(1);

  std::string data_dir = dir.path + "/data";
  std::filesystem::create_directory(data_dir);
  auto loader = gs::LoaderFactory::CreateFragmentLoader(
      data_dir, schema.value(), cfg.value());
  auto result = loader->LoadFragment();
  (void) result;
  return 0;
}
