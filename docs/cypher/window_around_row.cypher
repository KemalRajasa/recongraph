// All transitions that start within +-$w of one row, with the rows they leave and reach, on the TEMPORAL graph.
// The anchor time t0 is the t_src of the transition leaving the row, or the t_dst of the one reaching it (the last row).
// Import: the temporal graph, then import_rows.cypher (without it src_row and dst_row are null).
// Params: $row = row_index (recongraph_events.csv, src_row/dst_row of the edges); $w = window in microseconds.
OPTIONAL MATCH ()-[leaving:NEXT {src_row: $row}]->()
OPTIONAL MATCH ()-[reaching:NEXT {dst_row: $row}]->()
WITH coalesce(leaving.t_src_us, reaching.t_dst_us) AS t0
WHERE t0 IS NOT NULL
MATCH p = (u)-[e:NEXT]->(v)
WHERE e.t_src_us >= t0 - $w AND e.t_src_us <= t0 + $w
OPTIONAL MATCH (a:Row {row_index: e.src_row})
OPTIONAL MATCH (b:Row {row_index: e.dst_row})
RETURN e.seq AS seq, u.event AS src, v.event AS dst, e.t_src AS t_src, e.t_dst AS t_dst,
       a AS src_row, b AS dst_row, p
ORDER BY seq;
