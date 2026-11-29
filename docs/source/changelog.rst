Changelog
=========

Unreleased
----------

- **Changed default:** ``--node=drain`` maps every row of the timeline under an event identity: ``Provider:EventID``
  for EVTX, ``data_type:timestamp_desc`` for structured artefacts, a Drain3 template for free text. Sigma stays an annotation on rows
  and nodes (``sigma_hits``, ``sigma_rules``, ``sigma_max_level``). ``--node=sigma`` reproduces the previous behavior,
  with byte-identical GraphML files.
- ``--export-csv`` has an ``event_key`` column; ``<graph>.meta.json`` records the configuration of each run.
- New dependency: ``drain3==0.9.11``.
- **Changed output:** each run writes to one folder, ``-o``/``--output-dir`` (default ``recongraph_output/<input>_<node mode>``), with
  ``recongraph_agg.graphml``, ``recongraph_temporal.graphml`` and ``recongraph_meta.json`` always present. ``--export-events`` replaces
  ``--export-csv``, ``--export-sigma`` takes no value, ``--temporal-output`` is removed, and ``recongraph_meta.json`` replaces the
  ``<graph>.meta.json`` files mentioned above. An earlier run in the folder stops the run unless ``--overwrite`` is given.
- **Changed input:** a Linux audit log in Plaso JSONL (``selinux:line``) becomes one row per audit event instead of one per
  record, with the records in the order auditd wrote them; its ``--node=drain`` key is ``auditd:<audit_type>[:<system_call>]``
  instead of one ``selinux:line:Content Modification Time`` node.
- **Changed Sigma matching:** Linux audit events get the logsource token ``auditd``, so ``service: auditd`` rules apply,
  and are matched record by record on auditd field names (``audit_records`` column), hex-encoded text decoded.
- **Changed Sigma matching:** a successful ``execve`` in a Linux audit log is also a ``process_creation`` event, with
  ``Image``, ``CommandLine`` and ``CurrentDirectory`` columns, so Linux ``process_creation`` rules apply.
- **Changed input:** an Apache access log in Plaso JSONL (``apache:access_log:entry``) gets the logsource token
  ``webserver`` and the Sigma webserver fields (``cs-uri-query`` holds path and query); its ``--node=drain`` key is
  ``apache:access_log:entry:<method>:<status>`` instead of one ``apache:access_log:entry:Recorded Time`` node.
- **Changed Sigma matching:** rule values are Sigma strings: ``*`` and ``?`` are wildcards and ``\*``, ``\?``, ``\\``
  escapes, as in the Sigma specification and Hayabusa. Before, values were compared as written, so rules with a
  wildcard or a double backslash (``\\Users\\*\\Downloads\\``, ``\\\\.\\pipe``) did not match what they describe.
- **Changed samples:** ``dataset/`` holds ``windows_sideload``, ``windows_psexec`` (EVTX-ATTACK-SAMPLES, GPL-3.0, with
  the original EVTX) and ``linux_cam-lds`` (CAM-LDS, CC-BY-4.0), each with its Plaso timeline (JSON Lines and CSV),
  the ReconGraph output of both node modes, xz-compressed, and a README with source, license and the commands that
  made it. They replace samples ``1`` to ``3``, and the regression tests that read the CSVs of those samples are
  removed. The Examples page follows the new samples and uses ``-o`` as an output folder.
- **Changed Docker image:** it no longer bundles the SigmaHQ ``sigma_core`` rules (release ``r2026-01-01``) or sets
  ``SIGMA_RULES_PATH``: mount a rules folder and pass ``-r``, as outside Docker. The image is built from
  ``python:3.14.4-slim``, pinned by digest, instead of ``python:3.13-slim``, and installs the dependency versions
  in the new ``requirements-lock.txt``. The Docker examples run the container with ``-u "$(id -u):$(id -g)"``, so
  output files belong to the user instead of ``root``.
- **New:** ``python -m recongraph.reconstruct --mode time`` takes ``--src-row``/``--dst-row``: the walks leave through the
  transition leaving one row and arrive through the transition arriving at another, so one process among many in
  ``Microsoft-Windows-Sysmon:1`` can be followed to a later row. ``--src``/``--dst`` become optional when a row is
  given.
- **Changed output:** ``recongraph_sigma.csv`` starts with a ``row_index`` column, the ``src_row``/``dst_row`` of the
  temporal edges, so a row can be found without counting lines: a field may span several lines (Linux audit events
  join their records with newlines). An input column named ``row_index`` is written as ``input_row_index``.
- **New Neo4j queries:** ``docs/cypher/import_rows.cypher`` imports the rows of ``recongraph_sigma.csv`` as ``:Row`` nodes
  linked to their events; ``walk_rows.cypher`` lists a walk of ``reconstruct --mode time`` with its rows,
  ``window_around_row.cypher`` the transitions around a row, and ``aggregate_view.cypher`` draws the aggregate graph
  from the temporal one. The CSV import needs ``dbms.import.csv.legacy_quote_escaping=false``.

v0.0.3
------

- Added Dockerfile for ReconGraph.

v0.0.2
------

- Added documentation for ReconGraph.
- Added test automation for ReconGraph.

v0.0.1
------

- Initial release of ReconGraph.
- Basic graph reconstruction functionality from log files.
- Support for weighted edges and anomaly highlighting.
- GraphML export support.
