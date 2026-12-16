// Fuzzes the request-body parsing of the Interactive vertex/edge CRUD HTTP API
// (POST/PUT /v1/graph/{id}/vertex|edge). The server
// (flex/engines/http_server/actor/executor.act.cc) parses the body with
// rapidjson::Document::Parse and hands it to GraphDBOperations::CreateVertex /
// CreateEdge / UpdateVertex / UpdateEdge. Each of those checks the top-level
// shape, then turns every element into VertexData/EdgeData with upstream's
// GraphDBOperations::inputVertex / inputEdge, which validate it against the
// graph schema (checkVertexSchema / checkEdgeSchema, ConvertStringToAny).
// That parse + validate stage is what this harness drives, with upstream's own
// graph_db_operations.cc compiled in.
//
// First input byte selects the operation, the rest is the JSON body.
//
// The storage stage after it (insertVertex/updateEdge on a GraphDBSession)
// needs flex_graph_db, which links the GIE runtime (runtime_execute and the
// generated IR protobufs); it is not built here. inputVertex/inputEdge take a
// GraphDBSession& but never use it (graph_db_operations.cc:262-344), so the
// harness passes a reference to inert storage the size of a session.
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

#include <rapidjson/document.h>
#include <yaml-cpp/yaml.h>

#include "flex/engines/graph_db/database/graph_db.h"
#include "flex/engines/graph_db/database/graph_db_session.h"
#include "flex/storages/rt_mutable_graph/schema.h"
#include "flex/utils/result.h"
#include "fuzz_common.h"

// inputVertex / inputEdge are private static members; every header they depend
// on is already included above, so only GraphDBOperations' access changes.
#define private public
#include "flex/engines/graph_db/database/graph_db_operations.h"
#undef private

using gs::GraphDBOperations;

static const gs::Schema* g_schema = nullptr;
alignas(gs::GraphDBSession) static unsigned char
    g_session_storage[sizeof(gs::GraphDBSession)];

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  fuzz::QuietLogging((*argv)[0]);
  fuzz::ScratchDir dir;
  std::string path = dir.Write("graph.yaml", fuzz::kSchemaYaml);
  auto res = gs::Schema::LoadFromYaml(path);
  if (!res.ok()) abort();
  g_schema = new gs::Schema(res.value());
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  std::string body((const char*) data + 1, size - 1);
  rapidjson::Document input_json;
  if (input_json.Parse(body.c_str()).HasParseError()) return 0;

  const gs::Schema& schema = *g_schema;
  gs::GraphDBSession& session =
      *reinterpret_cast<gs::GraphDBSession*>(g_session_storage);
  std::vector<gs::VertexData> vertex_data;
  std::vector<gs::EdgeData> edge_data;
  // The shape checks below are copied from the matching
  // GraphDBOperations::{CreateVertex,CreateEdge,UpdateVertex,UpdateEdge}.
  try {
    switch (data[0] % 4) {
    case 0:  // CreateVertex
      if (input_json.HasMember("vertex_request") == false ||
          input_json["vertex_request"].IsArray() == false ||
          input_json["vertex_request"].Size() == 0 ||
          (input_json.HasMember("edge_request") &&
           input_json["edge_request"].IsArray() == false)) {
        return 0;
      }
      for (auto& v : input_json["vertex_request"].GetArray()) {
        vertex_data.push_back(
            GraphDBOperations::inputVertex(v, schema, session));
      }
      for (auto& e : input_json["edge_request"].GetArray()) {
        edge_data.push_back(GraphDBOperations::inputEdge(e, schema, session));
      }
      break;
    case 1:  // CreateEdge
      if (input_json.IsArray() == false || input_json.Size() == 0) return 0;
      for (auto& e : input_json.GetArray()) {
        edge_data.push_back(GraphDBOperations::inputEdge(e, schema, session));
      }
      break;
    case 2:  // UpdateVertex
      if (!input_json.IsObject() || !input_json.HasMember("vertex_request") ||
          !input_json["vertex_request"].IsArray()) {
        return 0;
      }
      for (auto& v : input_json["vertex_request"].GetArray()) {
        vertex_data.push_back(
            GraphDBOperations::inputVertex(v, schema, session));
      }
      break;
    case 3:  // UpdateEdge
      if (!input_json.IsArray()) return 0;
      for (auto& e : input_json.GetArray()) {
        edge_data.push_back(GraphDBOperations::inputEdge(e, schema, session));
      }
      break;
    }
  } catch (std::exception& e) {
    // The four operations catch std::exception and return INVALID_SCHEMA.
    return 0;
  }
  size_t n = 0;
  for (auto& v : vertex_data) n += v.pk_value.to_string().size();
  for (auto& e : edge_data) n += e.property_value.to_string().size();
  (void) n;
  return 0;
}
