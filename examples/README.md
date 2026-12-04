# Examples

`poisoned-project/` is a synthetic, inert project for trying vouchmcp. It contains:

- an MCP config that launches an unpinned package (`@example/calculator-mcp` is a made-up name);
- a saved `tools/list` response with a tool-poisoning description, in the style of the Invariant Labs write-up.

Nothing here runs. Try it:

```sh
vouchmcp scan examples/poisoned-project
vouchmcp scan examples/poisoned-project --format html -o report.html
```
