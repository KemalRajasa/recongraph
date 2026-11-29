// The transitions of one walk, in order, with the rows they leave and reach, on the TEMPORAL graph.
// Import: the temporal graph, then import_rows.cypher (without it src_row and dst_row are null).
// Params: $seqs = the seq of each transition of the walk, in order, e.g. the "seq" values of one path in the JSON of
// python -m recongraph.reconstruct --mode time --out.
UNWIND range(0, size($seqs) - 1) AS step
MATCH p = (u)-[e:NEXT {seq: $seqs[step]}]->(v)
OPTIONAL MATCH (a:Row {row_index: e.src_row})
OPTIONAL MATCH (b:Row {row_index: e.dst_row})
RETURN step, e.seq AS seq, u.event AS src, v.event AS dst, e.t_src AS t_src, e.t_dst AS t_dst,
       a AS src_row, b AS dst_row, p
ORDER BY step;
