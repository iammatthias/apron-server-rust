//! An iterative pass over untrusted JSON before any recursive decoder sees
//! it. rust-stdlib's decoders refuse past a stack budget, about 2,000
//! levels on a 2 MiB thread, but its encoder recurses once per level with
//! no budget, so a value the decoder takes overflows the stack when this
//! server writes it back out (request fingerprints, webhook answers) and
//! aborts the process (docs/PORT.md, "Pending rust-stdlib fixes"). The token
//! decoder keeps its stack on the heap.

use rust_stdlib::encoding::json::jsontext::{self, Error};

/// The deepest JSON a recursive decoder is handed. Far below what overflows
/// a 2 MiB stack when encoded again, far above any value the protocol or a
/// passkey's client data needs (frames stop at 8).
pub const MAX_DECODE_DEPTH: usize = 128;

/// jsontext's MAX_NESTING_DEPTH, Go's maxNestingDepth, which it does not export.
const JSONTEXT_MAX_DEPTH: usize = 10_000;

/// A top-level member of an object, as the envelope checks need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    String(String),
    Other,
}

/// The shape of one valid JSON value: how many values it holds, object
/// names not counted, how deeply it nests, and, for an object, its
/// top-level `method` and `id`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shape {
    pub nodes: usize,
    pub depth: usize,
    pub object: bool,
    pub method: Option<Member>,
    pub id: Option<Member>,
}

/// The shape of `payload` when it is exactly one valid JSON value under
/// jsontext's default rules (those of `Value::is_valid(&[])`), else None.
/// Past jsontext's own nesting limit the rest is not read: the shape is
/// returned with a depth above it and whatever members came before.
pub fn scan(payload: &[u8]) -> Option<Shape> {
    let mut decoder = jsontext::Decoder::from_buffer(payload.to_vec(), &[]);
    let mut shape = Shape::default();
    let mut values = 0;
    let mut pending: Option<bool> = None; // the next value is method's (true) or id's (false)
    loop {
        let token = match decoder.read_token() {
            Ok(token) => token,
            Err(Error::Eof) => return (values == 1).then_some(shape),
            // jsontext refuses a level past its own limit, wrapped in a
            // syntactic error; the open levels tell that one apart.
            Err(_) if decoder.stack_depth() >= JSONTEXT_MAX_DEPTH => {
                shape.depth = usize::MAX;
                return Some(shape);
            }
            Err(_) => return None,
        };
        let kind = token.kind();
        let level = decoder.stack_depth();
        if kind == jsontext::KIND_END_OBJECT || kind == jsontext::KIND_END_ARRAY {
            values += usize::from(level == 0);
            continue;
        }
        let container = kind == jsontext::KIND_BEGIN_OBJECT || kind == jsontext::KIND_BEGIN_ARRAY;
        if container {
            shape.depth = shape.depth.max(level);
            if level == 1 && values == 0 && shape.nodes == 0 {
                shape.object = kind == jsontext::KIND_BEGIN_OBJECT;
            }
        } else {
            values += usize::from(level == 0);
            if kind == jsontext::KIND_STRING {
                // A name leaves its object an odd number of tokens long.
                let (parent, length) = decoder.stack_index(level);
                if parent == jsontext::KIND_BEGIN_OBJECT && length % 2 == 1 {
                    if level == 1 && shape.object {
                        pending = match token.string_bytes().as_slice() {
                            b"method" => Some(true),
                            b"id" => Some(false),
                            _ => None,
                        };
                    }
                    continue;
                }
            }
        }
        if let Some(method) = pending.take() {
            let member = if kind == jsontext::KIND_STRING {
                Member::String(String::from_utf8_lossy(&token.string_bytes()).into_owned())
            } else {
                Member::Other
            };
            *(if method {
                &mut shape.method
            } else {
                &mut shape.id
            }) = Some(member);
        }
        shape.nodes += 1;
    }
}

/// Whether `payload` is one valid JSON value that a recursive decoder may
/// take: nested at most MAX_DECODE_DEPTH deep.
pub fn decodable(payload: &[u8]) -> bool {
    scan(payload).is_some_and(|s| s.depth <= MAX_DECODE_DEPTH)
}

/// Whether `payload` opens more than MAX_DECODE_DEPTH objects or arrays at
/// once, counted bytewise outside strings with no regard for validity, for
/// a decoder with looser rules than jsontext's (Go v1 takes duplicate names
/// and lone surrogates): whatever it takes, it cannot nest deeper than the
/// brackets do, and a document that is merely invalid still gets its error.
pub fn nests_too_deep(payload: &[u8]) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in payload {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_DECODE_DEPTH {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize) -> Vec<u8> {
        [b"[".repeat(depth), b"]".repeat(depth)].concat()
    }

    #[test]
    fn test_scan_counts_nodes_and_depth_of_one_value() {
        let shape = scan(br#"{"a":[1,{"b":null}],"c":"x","id":"q","method":7}"#).unwrap();
        assert_eq!((shape.nodes, shape.depth, shape.object), (8, 3, true));
        assert_eq!(shape.id, Some(Member::String("q".into())));
        assert_eq!(shape.method, Some(Member::Other));
        let shape = scan(br#"{"a":{"id":"inner"},"method":"m"}"#).unwrap();
        assert_eq!(
            (shape.id, shape.method),
            (None, Some(Member::String("m".into())))
        );
        assert_eq!(
            scan(b" 7 ").map(|s| (s.nodes, s.depth, s.object)),
            Some((1, 0, false))
        );
        assert_eq!(
            scan(b"[]").map(|s| (s.nodes, s.depth, s.object)),
            Some((1, 1, false))
        );
    }

    #[test]
    fn test_scan_refuses_what_is_valid_refuses() {
        for bad in [
            &b""[..],
            b"  ",
            b"[",
            b"[1,]",
            b"{} {}",
            b"1 2",
            br#"{"a":1,"a":2}"#,
            b"\"\xff\"",
        ] {
            assert_eq!(scan(bad), None, "{:?}", String::from_utf8_lossy(bad));
            assert!(!jsontext::Value::from(bad).is_valid(&[]), "{bad:?}");
        }
    }

    /// Runs on a 2 MiB thread, the stack of a connection's or webhook's
    /// thread, at a depth past what the recursive decoders take.
    #[test]
    fn test_scan_takes_deep_nesting_on_a_small_stack() {
        let shape = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| scan(&nested(9_000)))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(shape.map(|s| s.depth), Some(9_000));
        let past_limit = [
            b"{\"id\":\"q\",\"a\":".to_vec(),
            nested(20_000),
            b"}".to_vec(),
        ]
        .concat();
        let shape = scan(&past_limit).unwrap();
        assert_eq!(
            (shape.depth, shape.id),
            (usize::MAX, Some(Member::String("q".into())))
        );
        assert!(!decodable(&nested(MAX_DECODE_DEPTH + 1)));
        assert!(decodable(&nested(MAX_DECODE_DEPTH)));
        assert!(nests_too_deep(&nested(MAX_DECODE_DEPTH + 1)));
        assert!(!nests_too_deep(&nested(MAX_DECODE_DEPTH)));
        // Unclosed, and so invalid, it still reaches a recursive decoder.
        assert!(nests_too_deep(&b"[".repeat(MAX_DECODE_DEPTH + 1)));
        assert!(!nests_too_deep(br#"{"a":1,"a":2}"#));
        assert!(!nests_too_deep(b"not json"));
        // Brackets inside strings, escaped quotes included, do not count.
        let quoted = [
            b"[\"\\\"".to_vec(),
            b"[".repeat(MAX_DECODE_DEPTH + 1),
            b"\"]".to_vec(),
        ]
        .concat();
        assert!(!nests_too_deep(&quoted));
        // Neither a lone surrogate nor invalid UTF-8 ends the count.
        for prefix in [&br#"{"a":"\ud800","x":"#[..], b"{\"a\":\"\xff\",\"x\":"] {
            assert!(nests_too_deep(
                &[prefix, &b"[".repeat(MAX_DECODE_DEPTH + 1)].concat()
            ));
        }
    }
}
