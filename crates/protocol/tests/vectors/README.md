# Protocol vectors

One file per message kind, committed as lowercase hex of a **whole frame**, so a client
written in any language can check its own encoder against this crate's without building
it. File names are `<kind>-<case>.hex`: `0011` is the kind tag from `Message::kind`, and
the case says which shape of that message is covered.

## Frame layout

```text
offset  size  field
0       2     protocol version, big-endian u16   (vectors under v1/ hold 1)
2       2     crypto suite, big-endian u16       (v1/ holds 1)
4       2     message kind, big-endian u16
6       4     body length in bytes, big-endian u32
10      n     body
```

Inside a body, in the order the variant's fields are listed in `crates/protocol/src/lib.rs`:

| Field | Encoding |
|---|---|
| `u8` / `u16` / `u32` / `u64` | big-endian, unpadded |
| a boolean flag | one byte, `0` or `1`; anything else is refused |
| bytes, text, an identifier | `u32` length, then that many bytes |
| text | UTF-8, no terminator; invalid UTF-8 is refused |
| an identifier | its qualified catalog text, e.g. `u1:alb:trip` |
| an optional value | one flag byte, then the value when the flag is `1` |
| a list | `u32` count, then each item |
| an owner context | `u16` tag `1` = personal vault, `2` = shared family, then the id |
| a membership role | `u16` tag `1` = owner, `2` = member |
| a key envelope | recipient id, `u16` suite, `u32`-prefixed opaque sealed bytes |

There is no padding, no alignment, no map, and no field whose order depends on a build, so
an encoder and a decoder that agree on the version agree byte for byte.

## Reading a frame

A reader must check the two versions in the header before touching the body, and must fail
apart: an unknown protocol version means "different rules", an unknown crypto suite means
"different key wrapping", and both differ from a malformed payload. A frame is refused when
it is shorter than its own lengths promise, when it carries bytes beyond its declared body,
when a length is over `MAX_BODY_LEN` / `MAX_FIELD_LEN` or a list is over `MAX_ITEMS`, when a
flag is neither 0 nor 1, when text is not UTF-8, when an identifier fails the catalog's own
parse, or when the fields do not occupy exactly the declared body.

## Changing the format

`cargo test -p protocol` fails when the encoder's bytes move while these files do not. To
rewrite them deliberately:

```bash
UKIYO_PROTOCOL_VECTORS=1 cargo test -p protocol --test golden_vectors
```

That is a wire-format change. It goes with a new `PROTOCOL_VERSION` and a new `v<N>/`
directory; the old directory stays as the record peers still speak, and this crate must keep
refusing what it does not implement.

## Stability

`PROTOCOL_VERSION` and the vectors under `v1/` are **unstable until software version
1.0.0 is released**. Before 1.0.0 a version bump may change frame layout, field order or
message semantics with no backwards-compatibility promise; these vectors are cross-client
regression checks for the current encoder, not a frozen wire contract. While unstable
(`0.MINOR.PATCH`), a client is **only guaranteed to work with a server at the same minor
version** — different minor lines may not interoperate. From 1.0.0 onward, a wire-format
change requires a new `PROTOCOL_VERSION`, a new `v<N>/` directory, and a recorded
compatibility decision.
