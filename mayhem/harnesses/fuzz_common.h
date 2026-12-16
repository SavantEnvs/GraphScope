// Shared helpers for the GraphScope Interactive (flex) fuzz harnesses.
#pragma once
#include <glog/logging.h>
#include <stdlib.h>
#include <unistd.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>

namespace fuzz {

// Per-input scratch directory under $TMPDIR (fallback /tmp); removed by the
// destructor so no state survives between inputs.
struct ScratchDir {
  std::string path;
  ScratchDir() {
    const char* t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/gsfuzz-XXXXXX";
    if (mkdtemp(&tmpl[0]) == nullptr) abort();
    path = tmpl;
  }
  ~ScratchDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  std::string Write(const std::string& name, const std::string& content) const {
    std::string p = path + "/" + name;
    std::ofstream out(p, std::ios::binary);
    out.write(content.data(), content.size());
    return p;
  }
};

inline void QuietLogging(const char* argv0) {
  static bool done = false;
  if (done) return;
  done = true;
  google::InitGoogleLogging(argv0 ? argv0 : "fuzz");
  FLAGS_logtostderr = true;
  FLAGS_minloglevel = 2;  // ERROR+FATAL only: INFO logging per input is slow
}

// Fixed graph schema: the modern_graph example with var_char properties (small
// max_length so over-long strings hit the truncation path) and a string
// primary key on `software` (string LFIndexer).
static const char kSchemaYaml[] = R"(name: modern_graph
version: v0.1
store_type: mutable_csr
schema:
  vertex_types:
    - type_id: 0
      type_name: person
      x_csr_params:
        max_vertex_num: 64
      properties:
        - property_id: 0
          property_name: id
          property_type:
            primitive_type: DT_SIGNED_INT64
        - property_id: 1
          property_name: name
          property_type:
            string:
              var_char:
                max_length: 8
        - property_id: 2
          property_name: age
          property_type:
            primitive_type: DT_SIGNED_INT32
      primary_keys:
        - id
    - type_id: 1
      type_name: software
      x_csr_params:
        max_vertex_num: 64
      properties:
        - property_id: 0
          property_name: id
          property_type:
            string:
              var_char:
                max_length: 16
        - property_id: 1
          property_name: lang
          property_type:
            string:
              long_text:
      primary_keys:
        - id
  edge_types:
    - type_id: 0
      type_name: knows
      vertex_type_pair_relations:
        - source_vertex: person
          destination_vertex: person
          relation: MANY_TO_MANY
      properties:
        - property_id: 0
          property_name: weight
          property_type:
            primitive_type: DT_DOUBLE
    - type_id: 1
      type_name: created
      vertex_type_pair_relations:
        - source_vertex: person
          destination_vertex: software
          relation: MANY_TO_ONE
      properties:
        - property_id: 0
          property_name: note
          property_type:
            string:
              var_char:
                max_length: 4
)";

}  // namespace fuzz
