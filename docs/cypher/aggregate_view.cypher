// The AGGREGATE graph drawn from the TEMPORAL graph, without importing it into a second database: one virtual
// NEXT_AGG relationship per pair of events, weight = number of transitions, as in recongraph_agg.graphml.
// Import: the temporal graph. :Row nodes (import_rows.cypher) have no NEXT and are left out. Needs APOC.
MATCH (a)-[r:NEXT]->(b)
WITH a, b, count(r) AS weight
RETURN a, b, weight, apoc.create.vRelationship(a, 'NEXT_AGG', {weight: weight}, b) AS rel
ORDER BY weight DESC;
