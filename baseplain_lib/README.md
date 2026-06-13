# baseplain_lib

Graph extension modules for `baseplain`. Each run of the tool produces a
scoped dependency graph centred on the matched files, expanded N hops outward,
saved to `.baseplain/` at the caller's working directory.

## Modules

- `output_paths.py` - finds `.baseplain/` output dir, generates unique basenames
- `graph_resolver.py` - resolves TypeScript imports to file paths
- `graph_builder.py` - builds the scoped `networkx.DiGraph`
- `graph_output.py` - writes `.txt`, `.json`, `.png` outputs

## Requirements

- networkx
- matplotlib

Install both: `pip install networkx matplotlib`

## Outputs per run

Three files per query in `.baseplain/`:

- `graph_<scope>_<filter>_d<depth><direction>.txt` - human summary
- `graph_<scope>_<filter>_d<depth><direction>.json` - full graph data
- `graph_<scope>_<filter>_d<depth><direction>.png` - 1920x1080 visualization

Same query -> same filename -> overwrites cleanly.
Different query -> different filename -> coexists.

## Disabling

`baseplain --no-graph` skips all graph generation. Output is byte-identical
to pre-graph versions of the tool.
