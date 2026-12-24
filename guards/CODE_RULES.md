# Code rules for synthesized guards

The host checks these before a guard is attached or published.

- The source is formatted as `rustfmt` would format it.
- `clippy` reports nothing (`-D warnings`).
- No `unwrap`, `expect`, `panic!` or indexing that can panic: refuse with `Err`.
- Functions are short and named `verb_noun` (`is_valid_body`, `read_name_field`).
- Limits are named constants, not numbers in the middle of an expression.
- A comment says why, never what.
- A valid body is returned exactly as received.
