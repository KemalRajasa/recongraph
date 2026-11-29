// Rows of recongraph_sigma.csv (--export-sigma) as :Row nodes, each linked to the event it belongs to, on the TEMPORAL graph.
// Run after: CALL apoc.import.graphml('temporal.graphml', {readLabels: true, storeNodeIds: true, defaultRelationshipType: 'NEXT'})
// Copy recongraph_sigma.csv into the import folder of Neo4j. The CSV quotes fields as RFC 4180 ("" inside a field), so Neo4j
// needs dbms.import.csv.legacy_quote_escaping=false (Docker: -e NEO4J_dbms_import_csv_legacy__quote__escaping=false);
// with the default a field holding \" (Linux audit_records JSON) fails to parse. Run with cypher-shell (each statement commits on its own);
// in Neo4j Browser prefix the LOAD CSV and MATCH statements with :auto.
// Params: $file = URL of the CSV, e.g. 'file:///recongraph_sigma.csv'.
// Running it again on the same database updates the rows instead of adding new ones.
// Every CSV record becomes one :Row with its non-empty columns as properties; row_index is an integer, the src_row/dst_row
// of the NEXT relationships. (:Row)-[:MEMBER_OF]->(event) links every row a transition leaves or reaches; with
// --node=sigma the rows without a Sigma label stay as :Row without MEMBER_OF. The GraphML file is not changed.
CREATE INDEX row_index IF NOT EXISTS FOR (r:Row) ON (r.row_index);
CREATE INDEX next_seq IF NOT EXISTS FOR ()-[e:NEXT]-() ON (e.seq);
CREATE INDEX next_t_src_us IF NOT EXISTS FOR ()-[e:NEXT]-() ON (e.t_src_us);
LOAD CSV WITH HEADERS FROM $file AS line
CALL (line) {
  MERGE (r:Row {row_index: toInteger(line.row_index)})
  SET r = apoc.map.clean(line, [], ['']), r.row_index = toInteger(line.row_index)
} IN TRANSACTIONS OF 5000 ROWS;
MATCH (u)-[e:NEXT]->()
CALL (u, e) {
  MATCH (a:Row {row_index: e.src_row})
  MERGE (a)-[:MEMBER_OF]->(u)
} IN TRANSACTIONS OF 5000 ROWS;
MATCH ()-[e:NEXT]->(v)
CALL (v, e) {
  MATCH (b:Row {row_index: e.dst_row})
  MERGE (b)-[:MEMBER_OF]->(v)
} IN TRANSACTIONS OF 5000 ROWS;
