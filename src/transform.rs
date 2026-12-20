//! Byte-level transforms from WinHex's tools: unifying and dividing odd/even
//! bytes or words, swapping byte order and concatenating/splitting data.
//!
//! [`ProcessorGraph`] chains the same kind of operations - text and hex
//! decodings, decompression, hashing, crypto, slicing and replacement - into a
//! validated node graph. Running it returns the processed bytes, so a view can
//! decode data before display without touching the source document, as a
//! data-processor pipeline does.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::analysis;
use crate::checksums::Algorithm;
use crate::encoding::{self, TextEncoding};
use crate::inflate;
use crate::luks::Aes;
use crate::regex::Regex;

/// Split a buffer into its even-indexed and odd-indexed bytes.
pub fn split_even_odd(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut even = Vec::with_capacity(data.len().div_ceil(2));
    let mut odd = Vec::with_capacity(data.len() / 2);
    for (index, &byte) in data.iter().enumerate() {
        if index % 2 == 0 {
            even.push(byte);
        } else {
            odd.push(byte);
        }
    }
    (even, odd)
}

/// Interleave two streams back into one buffer: the inverse of
/// [`split_even_odd`]. Extra bytes of the longer stream are appended.
pub fn interleave_even_odd(even: &[u8], odd: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(even.len() + odd.len());
    for index in 0..even.len().max(odd.len()) {
        if let Some(&byte) = even.get(index) {
            out.push(byte);
        }
        if let Some(&byte) = odd.get(index) {
            out.push(byte);
        }
    }
    out
}

/// Divide a buffer into `words` interleaved streams: stream `n` gets bytes
/// `n, n + words, n + 2 * words, ...`. `words` is clamped to at least 1.
pub fn divide_words(data: &[u8], words: usize) -> Vec<Vec<u8>> {
    let words = words.max(1);
    let mut streams = vec![Vec::new(); words];
    for (index, &byte) in data.iter().enumerate() {
        streams[index % words].push(byte);
    }
    streams
}

/// Reassemble streams produced by [`divide_words`].
pub fn unify_words(streams: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = streams.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for index in 0..streams.iter().map(Vec::len).max().unwrap_or(0) {
        for stream in streams {
            if let Some(&byte) = stream.get(index) {
                out.push(byte);
            }
        }
    }
    out
}

/// Reverse the bytes inside every group of `group` bytes, e.g. to change the
/// byte order of 16-bit words (`group` 2) or 32-bit values (`group` 4).
pub fn swap_bytes(data: &[u8], group: usize) -> Vec<u8> {
    let group = group.max(1);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(group) {
        out.extend(chunk.iter().rev());
    }
    out
}

/// Swap the two bytes of every 16-bit word.
pub fn swap_words(data: &[u8]) -> Vec<u8> {
    swap_bytes(data, 2)
}

/// Concatenate several buffers.
pub fn concatenate(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// Split a buffer at the given sizes. A size of 0 or a size past the end
/// yields what is available, and one final part holds the remainder.
pub fn split_at_sizes(data: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
    let mut parts = Vec::with_capacity(sizes.len() + 1);
    let mut offset: usize = 0;
    for &size in sizes {
        let end = offset.saturating_add(size).min(data.len());
        parts.push(data[offset..end].to_vec());
        offset = end;
    }
    if offset < data.len() || parts.is_empty() {
        parts.push(data[offset..].to_vec());
    }
    parts
}

/// A change applied to every element of a block, as in WinHex's "Modify Data".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Modification {
    /// Add `value` to every little-endian integer of `width` bytes (1, 2 or 4).
    /// `saturate` keeps the range limit; otherwise the carry is dropped.
    Add {
        value: i64,
        width: usize,
        signed: bool,
        saturate: bool,
    },
    Invert,
    /// Combine with a constant of one or more bytes, repeated over the block.
    Xor(Vec<u8>),
    Or(Vec<u8>),
    And(Vec<u8>),
    /// Rotate the first byte left by one bit, the second by two, and so on.
    RotateProgressive,
    /// Shift the block as one bit string, left when positive, filling zeros.
    ShiftBits(i32),
    /// Reverse the bytes inside every complete group of this size.
    ReverseOrder(usize),
}

/// A modified block and how often an addition hit the limit of its range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Modified {
    pub data: Vec<u8>,
    pub clipped: usize,
}

/// Apply `modification` to a copy of `data`. Bytes that do not fill a whole
/// element stay as they are.
pub fn modify(data: &[u8], modification: &Modification) -> Modified {
    let mut out = data.to_vec();
    let mut clipped = 0;
    let combine = |out: &mut [u8], key: &[u8], op: fn(u8, u8) -> u8| {
        for (byte, &other) in out.iter_mut().zip(key.iter().cycle()) {
            *byte = op(*byte, other);
        }
    };
    match modification {
        Modification::Add {
            value,
            width,
            signed,
            saturate,
        } => {
            let width = (*width).clamp(1, 4);
            let bits = 8 * width as u32;
            let (low, high) = if *signed {
                (-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
            } else {
                (0, (1i64 << bits) - 1)
            };
            for element in out.chunks_exact_mut(width) {
                let mut raw = [0u8; 8];
                raw[..width].copy_from_slice(element);
                let mut number = i64::from_le_bytes(raw);
                if *signed && number > high {
                    number -= 1i64 << bits;
                }
                let mut sum = number.saturating_add(*value);
                if *saturate && !(low..=high).contains(&sum) {
                    sum = sum.clamp(low, high);
                    clipped += 1;
                }
                element.copy_from_slice(&sum.to_le_bytes()[..width]);
            }
        }
        Modification::Invert => out.iter_mut().for_each(|byte| *byte = !*byte),
        Modification::Xor(key) => combine(&mut out, key, |a, b| a ^ b),
        Modification::Or(key) => combine(&mut out, key, |a, b| a | b),
        Modification::And(key) => combine(&mut out, key, |a, b| a & b),
        Modification::RotateProgressive => {
            for (index, byte) in out.iter_mut().enumerate() {
                *byte = byte.rotate_left((index % 8) as u32 + 1);
            }
        }
        Modification::ShiftBits(bits) => {
            let distance = bits.unsigned_abs() as usize;
            let total = data.len() * 8;
            let bit = |at: usize| data[at / 8] >> (7 - at % 8) & 1;
            out.fill(0);
            for at in 0..total {
                // Bit `at` of the result comes from further right for a left
                // shift and from further left for a right shift.
                let from = if *bits >= 0 {
                    at.checked_add(distance).filter(|&from| from < total)
                } else {
                    at.checked_sub(distance)
                };
                if let Some(from) = from {
                    out[at / 8] |= bit(from) << (7 - at % 8);
                }
            }
        }
        Modification::ReverseOrder(group) => {
            out.chunks_exact_mut((*group).max(1))
                .for_each(<[u8]>::reverse);
        }
    }
    Modified { data: out, clipped }
}

/// The bytes as a GREP expression matching exactly them.
pub fn grep_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("\\x{byte:02X}")).collect()
}

/// The bytes as a C array definition.
pub fn c_source(data: &[u8]) -> String {
    let mut out = format!("unsigned char data[{}] = {{\n", data.len());
    for (row, chunk) in data.chunks(12).enumerate() {
        let values: Vec<String> = chunk.iter().map(|byte| format!("0x{byte:02X}")).collect();
        let comma = if (row + 1) * 12 < data.len() { "," } else { "" };
        out.push_str(&format!("\t{}{comma}\n", values.join(", ")));
    }
    out.push_str("};\n");
    out
}

// ---------------------------------------------------------------------------
// Processor graph
// ---------------------------------------------------------------------------

/// Most nodes one [`ProcessorGraph`] may hold.
pub const MAX_NODES: usize = 256;
/// Most edges one [`ProcessorGraph`] may hold.
pub const MAX_EDGES: usize = 256;
/// Output cap of one node when the node does not set a lower one.
pub const DEFAULT_NODE_OUTPUT_LIMIT: usize = 64 * 1024 * 1024;
/// Cap on the bytes all nodes of one run may produce together.
pub const DEFAULT_TOTAL_OUTPUT_LIMIT: usize = 256 * 1024 * 1024;

/// Identifier of a processor within one graph.
pub type NodeId = u32;

/// A connection from one processor's output to another's input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Edge {
    /// Node whose output is read.
    pub from: NodeId,
    /// Node that reads it.
    pub to: NodeId,
}

/// Coarse category of an [`Operation`], for grouping it in a menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperationKind {
    Decode,
    Encode,
    Transform,
    Arithmetic,
    Decompress,
    Crypto,
    Hash,
    Analyze,
    Search,
    Text,
}

impl OperationKind {
    /// Every category, in display order.
    pub const ALL: [OperationKind; 10] = [
        OperationKind::Decode,
        OperationKind::Encode,
        OperationKind::Transform,
        OperationKind::Arithmetic,
        OperationKind::Decompress,
        OperationKind::Crypto,
        OperationKind::Hash,
        OperationKind::Analyze,
        OperationKind::Search,
        OperationKind::Text,
    ];

    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            OperationKind::Decode => "decode",
            OperationKind::Encode => "encode",
            OperationKind::Transform => "transform",
            OperationKind::Arithmetic => "arithmetic",
            OperationKind::Decompress => "decompress",
            OperationKind::Crypto => "crypto",
            OperationKind::Hash => "hash",
            OperationKind::Analyze => "analyze",
            OperationKind::Search => "search",
            OperationKind::Text => "text",
        }
    }
}

/// One operation a processor node applies to its input, with its parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Base64Decode,
    Base64Encode,
    HexDecode,
    HexEncode,
    UrlDecode,
    /// Decode bytes as text in the given encoding and output them as UTF-8.
    TextDecode(TextEncoding),
    Xor(u8),
    /// Rotate every byte left by this many bits (modulo 8).
    Rotate(u32),
    BitReverse,
    Add(u8),
    Sub(u8),
    Mul(u8),
    /// Byte-wise division; a zero divisor is an error.
    Div(u8),
    /// Raw DEFLATE (RFC 1951).
    Inflate,
    /// gzip (RFC 1952), all members concatenated.
    Gunzip,
    /// zlib (RFC 1950).
    Zlib,
    Reverse,
    /// Bytes from `start` up to `end`, clamped to the input; `None` means the
    /// end of the input.
    Slice {
        start: usize,
        end: Option<usize>,
    },
    /// Replace every non-overlapping occurrence of `find`.
    FindReplace {
        find: String,
        replace: String,
    },
    /// Replace every match of `pattern` with the literal `replace`.
    RegexReplace {
        pattern: String,
        replace: String,
    },
    /// Output the digest as uppercase hex text.
    Hash(Algorithm),
    /// Output the Shannon entropy as `<value> bits/byte` text.
    Entropy,
    /// AES-CBC decryption with a 16, 24 or 32-byte key and a 16-byte IV.
    AesCbcDecrypt {
        key: Vec<u8>,
        iv: Vec<u8>,
    },
    /// WinHex PC1 encryption. The key bytes (1-16) are the WinHex password;
    /// they are digested with PSCHF to the actual 128-bit PC1 key.
    Pc1Encrypt {
        key: Vec<u8>,
    },
    /// WinHex PC1 decryption (inverse of [`Operation::Pc1Encrypt`]).
    Pc1Decrypt {
        key: Vec<u8>,
    },
    Rot13,
    ToUpper,
    ToLower,
}

impl Operation {
    /// The category this operation belongs to.
    pub fn kind(&self) -> OperationKind {
        match self {
            Operation::Base64Decode
            | Operation::HexDecode
            | Operation::UrlDecode
            | Operation::TextDecode(_) => OperationKind::Decode,
            Operation::Base64Encode | Operation::HexEncode => OperationKind::Encode,
            Operation::BitReverse | Operation::Reverse | Operation::Slice { .. } => {
                OperationKind::Transform
            }
            Operation::Add(_) | Operation::Sub(_) | Operation::Mul(_) | Operation::Div(_) => {
                OperationKind::Arithmetic
            }
            Operation::Inflate | Operation::Gunzip | Operation::Zlib => OperationKind::Decompress,
            Operation::Xor(_)
            | Operation::Rotate(_)
            | Operation::AesCbcDecrypt { .. }
            | Operation::Pc1Encrypt { .. }
            | Operation::Pc1Decrypt { .. }
            | Operation::Rot13 => OperationKind::Crypto,
            Operation::Hash(_) => OperationKind::Hash,
            Operation::Entropy => OperationKind::Analyze,
            Operation::FindReplace { .. } | Operation::RegexReplace { .. } => OperationKind::Search,
            Operation::ToUpper | Operation::ToLower => OperationKind::Text,
        }
    }

    /// The canonical lowercase name used by the text format.
    pub fn name(&self) -> &'static str {
        match self {
            Operation::Base64Decode => "base64_decode",
            Operation::Base64Encode => "base64_encode",
            Operation::HexDecode => "hex_decode",
            Operation::HexEncode => "hex_encode",
            Operation::UrlDecode => "url_decode",
            Operation::TextDecode(_) => "text_decode",
            Operation::Xor(_) => "xor",
            Operation::Rotate(_) => "rotate",
            Operation::BitReverse => "bit_reverse",
            Operation::Add(_) => "add",
            Operation::Sub(_) => "sub",
            Operation::Mul(_) => "mul",
            Operation::Div(_) => "div",
            Operation::Inflate => "inflate",
            Operation::Gunzip => "gunzip",
            Operation::Zlib => "zlib",
            Operation::Reverse => "reverse",
            Operation::Slice { .. } => "slice",
            Operation::FindReplace { .. } => "find_replace",
            Operation::RegexReplace { .. } => "regex_replace",
            Operation::Hash(_) => "hash",
            Operation::Entropy => "entropy",
            Operation::AesCbcDecrypt { .. } => "aes_cbc_decrypt",
            Operation::Pc1Encrypt { .. } => "pc1_encrypt",
            Operation::Pc1Decrypt { .. } => "pc1_decrypt",
            Operation::Rot13 => "rot13",
            Operation::ToUpper => "to_upper",
            Operation::ToLower => "to_lower",
        }
    }

    /// The operation's parameters in text-format form, each preceded by a
    /// space; empty when it has none.
    fn params_text(&self) -> String {
        let mut out = String::new();
        match self {
            Operation::TextDecode(encoding) => {
                out.push_str(&format!(" encoding={}", text_encoding_name(*encoding)));
            }
            Operation::Xor(value)
            | Operation::Add(value)
            | Operation::Sub(value)
            | Operation::Mul(value)
            | Operation::Div(value) => out.push_str(&format!(" value=0x{value:02X}")),
            Operation::Rotate(shift) => out.push_str(&format!(" shift={shift}")),
            Operation::Slice { start, end } => {
                out.push_str(&format!(" start={start}"));
                if let Some(end) = end {
                    out.push_str(&format!(" end={end}"));
                }
            }
            Operation::FindReplace { find, replace } => {
                out.push_str(&format!(" find={} replace={}", quote(find), quote(replace)));
            }
            Operation::RegexReplace { pattern, replace } => {
                out.push_str(&format!(
                    " pattern={} replace={}",
                    quote(pattern),
                    quote(replace)
                ));
            }
            Operation::Hash(algorithm) => {
                out.push_str(&format!(" algorithm={}", algorithm_name(*algorithm)));
            }
            Operation::AesCbcDecrypt { key, iv } => {
                out.push_str(&format!(
                    " key={} iv={}",
                    encoding::format_hex(key, true, ""),
                    encoding::format_hex(iv, true, "")
                ));
            }
            Operation::Pc1Encrypt { key } | Operation::Pc1Decrypt { key } => {
                out.push_str(&format!(" key={}", encoding::format_hex(key, true, "")));
            }
            _ => {}
        }
        out
    }
}

/// Execution settings of one processor node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessorParams {
    /// Cap on this node's output; `None` uses the graph's limit.
    pub output_limit: Option<usize>,
}

/// One node of a [`ProcessorGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Processor {
    /// Unique identifier within the graph.
    pub id: NodeId,
    /// Category of `operation`, for grouping in a menu.
    pub kind: OperationKind,
    /// What the node does.
    pub operation: Operation,
    /// Node whose output feeds this one; `None` reads the graph input.
    pub input: Option<NodeId>,
    /// Execution settings.
    pub params: ProcessorParams,
}

impl Processor {
    /// A node without an input, reading the graph input.
    pub fn new(id: NodeId, operation: Operation) -> Self {
        Self {
            id,
            kind: operation.kind(),
            operation,
            input: None,
            params: ProcessorParams::default(),
        }
    }

    /// The same node reading `input` instead of the graph input.
    pub fn with_input(mut self, input: NodeId) -> Self {
        self.input = Some(input);
        self
    }

    /// The same node with a per-node output cap.
    pub fn with_output_limit(mut self, limit: usize) -> Self {
        self.params.output_limit = Some(limit);
        self
    }
}

/// A validated DAG of processors applied in order to one byte slice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessorGraph {
    /// Processors, in insertion order.
    pub nodes: Vec<Processor>,
    /// Connections, one per node that has an input.
    pub edges: Vec<Edge>,
}

impl ProcessorGraph {
    /// An empty graph, which returns its input unchanged.
    pub fn new() -> Self {
        Self::default()
    }

    /// A graph of `nodes` with the edges derived from their inputs.
    pub fn from_nodes(nodes: Vec<Processor>) -> Self {
        let mut graph = Self {
            nodes,
            edges: Vec::new(),
        };
        graph.rebuild_edges();
        graph
    }

    /// Append a node, adding the edge from its input when it has one.
    pub fn push(&mut self, processor: Processor) -> &mut Self {
        if let Some(input) = processor.input {
            self.edges.push(Edge {
                from: input,
                to: processor.id,
            });
        }
        self.nodes.push(processor);
        self
    }

    /// Recompute [`Self::edges`] from the inputs of [`Self::nodes`].
    pub fn rebuild_edges(&mut self) {
        self.edges = self
            .nodes
            .iter()
            .filter_map(|node| {
                node.input.map(|input| Edge {
                    from: input,
                    to: node.id,
                })
            })
            .collect();
    }

    /// The node with this id.
    pub fn node(&self, id: NodeId) -> Option<&Processor> {
        self.nodes.iter().find(|node| node.id == id)
    }

    /// Nodes that no other node reads from, in graph order.
    fn sinks(&self) -> Vec<NodeId> {
        let read: BTreeSet<NodeId> = self.nodes.iter().filter_map(|node| node.input).collect();
        self.nodes
            .iter()
            .map(|node| node.id)
            .filter(|id| !read.contains(id))
            .collect()
    }

    /// Check the structure: unique ids, matching edges, no cycles, one chain.
    ///
    /// Every node may read at most one input (its `input` field), and the
    /// graph must end in exactly one node so that [`Self::run`] has one output.
    pub fn validate(&self) -> Result<(), TransformError> {
        if self.nodes.len() > MAX_NODES {
            return Err(TransformError::TooManyNodes {
                count: self.nodes.len(),
                limit: MAX_NODES,
            });
        }
        if self.edges.len() > MAX_EDGES {
            return Err(TransformError::TooManyEdges {
                count: self.edges.len(),
                limit: MAX_EDGES,
            });
        }

        let mut ids = BTreeSet::new();
        for node in &self.nodes {
            if !ids.insert(node.id) {
                return Err(TransformError::DuplicateNode(node.id));
            }
        }

        for node in &self.nodes {
            if node.kind != node.operation.kind() {
                return Err(TransformError::KindMismatch {
                    node: node.id,
                    kind: node.kind,
                });
            }
            if let Some(input) = node.input {
                if input == node.id {
                    return Err(TransformError::SelfLoop(node.id));
                }
                if !ids.contains(&input) {
                    return Err(TransformError::UnknownNode(input));
                }
            }
        }

        let expected: BTreeSet<(NodeId, NodeId)> = self
            .nodes
            .iter()
            .filter_map(|node| node.input.map(|input| (input, node.id)))
            .collect();
        let mut seen = BTreeSet::new();
        for edge in &self.edges {
            if !seen.insert((edge.from, edge.to)) {
                return Err(TransformError::DuplicateEdge {
                    from: edge.from,
                    to: edge.to,
                });
            }
            if !ids.contains(&edge.from) || !ids.contains(&edge.to) {
                return Err(TransformError::UnknownNode(if ids.contains(&edge.from) {
                    edge.to
                } else {
                    edge.from
                }));
            }
        }
        if seen != expected {
            let node = expected
                .symmetric_difference(&seen)
                .next()
                .map(|&(_, to)| to)
                .unwrap_or_default();
            return Err(TransformError::EdgeMismatch { node });
        }

        for node in &self.nodes {
            let mut path = BTreeSet::new();
            let mut current = Some(node.id);
            while let Some(id) = current {
                if !path.insert(id) {
                    return Err(TransformError::Cycle { node: id });
                }
                current = self.node(id).and_then(|node| node.input);
            }
        }

        let sinks = self.sinks();
        if !self.nodes.is_empty() && sinks.len() != 1 {
            return Err(TransformError::MultipleOutputs { count: sinks.len() });
        }
        Ok(())
    }

    /// The processors from the first input to the single output, in order.
    fn chain(&self) -> Result<Vec<&Processor>, TransformError> {
        if self.nodes.is_empty() {
            return Ok(Vec::new());
        }
        let sinks = self.sinks();
        if sinks.len() != 1 {
            return Err(TransformError::MultipleOutputs { count: sinks.len() });
        }
        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        let mut current = Some(sinks[0]);
        while let Some(id) = current {
            if !seen.insert(id) {
                return Err(TransformError::Cycle { node: id });
            }
            let node = self.node(id).ok_or(TransformError::UnknownNode(id))?;
            chain.push(node);
            current = node.input;
        }
        chain.reverse();
        Ok(chain)
    }

    /// Run the chain over `input` with the default output caps.
    pub fn run(&self, input: &[u8]) -> Result<Vec<u8>, TransformError> {
        self.run_with_limits(input, DEFAULT_NODE_OUTPUT_LIMIT, DEFAULT_TOTAL_OUTPUT_LIMIT)
    }

    /// Run the chain over `input`, capping each node's output at `node_limit`
    /// (or its own lower limit) and all outputs together at `total_limit`.
    ///
    /// The source bytes are never modified; the result is a new buffer.
    pub fn run_with_limits(
        &self,
        input: &[u8],
        node_limit: usize,
        total_limit: usize,
    ) -> Result<Vec<u8>, TransformError> {
        self.validate()?;
        let chain = self.chain()?;
        if chain.is_empty() {
            return Ok(input.to_vec());
        }
        let sink = chain[chain.len() - 1].id;
        let mut outputs: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        let mut produced = 0usize;
        for node in chain {
            let source: &[u8] = match node.input {
                Some(parent) => outputs
                    .get(&parent)
                    .map(Vec::as_slice)
                    .ok_or(TransformError::UnknownNode(parent))?,
                None => input,
            };
            let node_limit = node.params.output_limit.unwrap_or(node_limit);
            let remaining = total_limit.saturating_sub(produced);
            let output = apply_operation(node, source, node_limit.min(remaining))?;
            if output.len() > node_limit {
                return Err(TransformError::OutputLimitExceeded {
                    node: node.id,
                    limit: node_limit,
                });
            }
            produced = produced.saturating_add(output.len());
            if produced > total_limit {
                return Err(TransformError::TotalLimitExceeded { limit: total_limit });
            }
            outputs.insert(node.id, output);
        }
        outputs
            .remove(&sink)
            .ok_or(TransformError::UnknownNode(sink))
    }

    /// The graph as text: one line per node, in graph order.
    ///
    /// ```text
    /// # hexcraft processor graph v1
    /// node 1 base64_decode
    /// node 2 gunzip input=1
    /// ```
    pub fn describe(&self) -> String {
        let mut out = String::new();
        for node in &self.nodes {
            out.push_str(&format!(
                "[{}] {} {}{}",
                node.id,
                node.kind.label(),
                node.operation.name(),
                node.operation.params_text()
            ));
            if let Some(input) = node.input {
                out.push_str(&format!(" <- [{input}]"));
            }
            if let Some(limit) = node.params.output_limit {
                out.push_str(&format!(" limit={limit}"));
            }
            out.push('\n');
        }
        out
    }

    /// Render the graph in the text format read by [`Self::from_text`].
    pub fn to_text(&self) -> String {
        let mut out = String::from("# hexcraft processor graph v1\n");
        for node in &self.nodes {
            out.push_str(&format!("node {} {}", node.id, node.operation.name()));
            if let Some(input) = node.input {
                out.push_str(&format!(" input={input}"));
            }
            if let Some(limit) = node.params.output_limit {
                out.push_str(&format!(" limit={limit}"));
            }
            out.push_str(&node.operation.params_text());
            out.push('\n');
        }
        out
    }

    /// Parse a graph written by [`Self::to_text`], or by hand.
    ///
    /// Each non-empty line that does not start with `#` is
    /// `node <id> <operation> [key=value ...]`. Numbers are decimal or
    /// `0x`-prefixed hex; strings are quoted with the escapes `\\`, `\"`,
    /// `\n`, `\r`, `\t`, `\0` and `\u{HEX}`. `input` names the upstream node
    /// and `limit` caps the node's output. Text errors carry the line number.
    pub fn from_text(text: &str) -> Result<Self, TransformError> {
        let mut nodes = Vec::new();
        let mut line_of: BTreeMap<NodeId, usize> = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let rest = trimmed
                .strip_prefix("node")
                .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
                .ok_or_else(|| {
                    text_error(line, format!("expected a node line, found {trimmed:?}"))
                })?;
            let processor = parse_node_line(rest).map_err(|message| text_error(line, message))?;
            if !ids.insert(processor.id) {
                return Err(text_error(
                    line,
                    format!("duplicate node id {}", processor.id),
                ));
            }
            line_of.insert(processor.id, line);
            nodes.push(processor);
        }
        let graph = Self::from_nodes(nodes);
        graph.validate().map_err(|error| {
            let node = match &error {
                TransformError::Cycle { node }
                | TransformError::SelfLoop(node)
                | TransformError::UnknownNode(node)
                | TransformError::KindMismatch { node, .. }
                | TransformError::EdgeMismatch { node } => Some(*node),
                _ => None,
            };
            let line = node.and_then(|id| line_of.get(&id).copied()).unwrap_or(1);
            text_error(line, error.to_string())
        })?;
        Ok(graph)
    }
}

/// Why a graph or one of its operations failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransformError {
    /// More nodes than [`MAX_NODES`].
    TooManyNodes { count: usize, limit: usize },
    /// More edges than [`MAX_EDGES`].
    TooManyEdges { count: usize, limit: usize },
    /// Two nodes share an id.
    DuplicateNode(NodeId),
    /// An input or edge names a node that is not in the graph.
    UnknownNode(NodeId),
    /// A node reads its own output.
    SelfLoop(NodeId),
    /// Following inputs from this node returns to it.
    Cycle { node: NodeId },
    /// The same connection is listed twice.
    DuplicateEdge { from: NodeId, to: NodeId },
    /// An edge disagrees with the nodes' `input` fields.
    EdgeMismatch { node: NodeId },
    /// A node's `kind` does not match its operation.
    KindMismatch { node: NodeId, kind: OperationKind },
    /// The graph does not end in exactly one output.
    MultipleOutputs { count: usize },
    /// A node's output passed its cap.
    OutputLimitExceeded { node: NodeId, limit: usize },
    /// The outputs of the whole run passed the total cap.
    TotalLimitExceeded { limit: usize },
    /// An operation rejected its input or parameters.
    InvalidOperation { node: NodeId, message: String },
    /// A division by a zero constant.
    DivisionByZero { node: NodeId },
    /// Malformed graph text, with the 1-based line.
    Text { line: usize, message: String },
}

impl fmt::Display for TransformError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransformError::TooManyNodes { count, limit } => {
                write!(
                    formatter,
                    "graph has {count} nodes, more than the {limit} allowed"
                )
            }
            TransformError::TooManyEdges { count, limit } => {
                write!(
                    formatter,
                    "graph has {count} edges, more than the {limit} allowed"
                )
            }
            TransformError::DuplicateNode(id) => {
                write!(formatter, "node {id} appears more than once")
            }
            TransformError::UnknownNode(id) => write!(formatter, "node {id} does not exist"),
            TransformError::SelfLoop(id) => write!(formatter, "node {id} feeds itself"),
            TransformError::Cycle { node } => write!(formatter, "node {node} is part of a cycle"),
            TransformError::DuplicateEdge { from, to } => {
                write!(formatter, "the edge {from} -> {to} appears more than once")
            }
            TransformError::EdgeMismatch { node } => {
                write!(formatter, "the edges do not match node {node}'s input")
            }
            TransformError::KindMismatch { node, kind } => write!(
                formatter,
                "node {node} is labelled {} but its operation is a different kind",
                kind.label()
            ),
            TransformError::MultipleOutputs { count } => {
                write!(
                    formatter,
                    "graph has {count} outputs; exactly one chain is required"
                )
            }
            TransformError::OutputLimitExceeded { node, limit } => {
                write!(formatter, "node {node} produced more than {limit} bytes")
            }
            TransformError::TotalLimitExceeded { limit } => {
                write!(
                    formatter,
                    "the graph produced more than {limit} bytes in total"
                )
            }
            TransformError::InvalidOperation { node, message } => {
                write!(formatter, "node {node}: {message}")
            }
            TransformError::DivisionByZero { node } => {
                write!(formatter, "node {node}: division by zero")
            }
            TransformError::Text { line, message } => {
                write!(formatter, "line {line}: {message}")
            }
        }
    }
}

impl std::error::Error for TransformError {}

fn text_error(line: usize, message: impl Into<String>) -> TransformError {
    TransformError::Text {
        line,
        message: message.into(),
    }
}

fn invalid(node: &Processor, message: impl Into<String>) -> TransformError {
    TransformError::InvalidOperation {
        node: node.id,
        message: message.into(),
    }
}

/// The input as UTF-8 text, or an error naming the node.
fn text_of<'a>(node: &Processor, data: &'a [u8]) -> Result<&'a str, TransformError> {
    std::str::from_utf8(data)
        .map_err(|error| invalid(node, format!("input is not UTF-8 text: {error}")))
}

fn rot13(byte: u8) -> u8 {
    match byte {
        b'a'..=b'z' => b'a' + (byte - b'a' + 13) % 26,
        b'A'..=b'Z' => b'A' + (byte - b'A' + 13) % 26,
        other => other,
    }
}

/// Apply one node's operation, producing at most `limit` bytes where the
/// operation can be bounded while running.
fn apply_operation(node: &Processor, data: &[u8], limit: usize) -> Result<Vec<u8>, TransformError> {
    use Operation as Op;
    Ok(match &node.operation {
        Op::Base64Decode => encoding::base64_decode(text_of(node, data)?)
            .map_err(|error| invalid(node, format!("base64 decode: {error}")))?,
        Op::Base64Encode => encoding::base64_encode(data).into_bytes(),
        Op::HexDecode => encoding::parse_hex(text_of(node, data)?)
            .map_err(|error| invalid(node, format!("hex decode: {error}")))?,
        Op::HexEncode => encoding::format_hex(data, false, "").into_bytes(),
        Op::UrlDecode => encoding::url_decode(text_of(node, data)?)
            .map_err(|error| invalid(node, format!("url decode: {error}")))?,
        Op::TextDecode(encoding) => encoding.decode(data).into_bytes(),
        Op::Xor(key) => data.iter().map(|byte| byte ^ key).collect(),
        Op::Rotate(shift) => {
            let shift = *shift % 8;
            data.iter().map(|byte| byte.rotate_left(shift)).collect()
        }
        Op::BitReverse => data.iter().map(|byte| byte.reverse_bits()).collect(),
        Op::Add(value) => data.iter().map(|byte| byte.wrapping_add(*value)).collect(),
        Op::Sub(value) => data.iter().map(|byte| byte.wrapping_sub(*value)).collect(),
        Op::Mul(value) => data.iter().map(|byte| byte.wrapping_mul(*value)).collect(),
        Op::Div(value) => {
            if *value == 0 {
                return Err(TransformError::DivisionByZero { node: node.id });
            }
            data.iter().map(|byte| byte / value).collect()
        }
        Op::Inflate => match inflate::inflate_with_limit(data, limit) {
            Ok(output) => output,
            Err(inflate::InflateError::OutputLimitExceeded { limit }) => {
                return Err(TransformError::OutputLimitExceeded {
                    node: node.id,
                    limit,
                });
            }
            Err(error) => return Err(invalid(node, format!("inflate: {error}"))),
        },
        Op::Gunzip => {
            let members = inflate::gunzip_members(data)
                .map_err(|error| invalid(node, format!("gunzip: {error}")))?;
            let mut output = Vec::new();
            for member in members {
                if output.len().saturating_add(member.len()) > limit {
                    return Err(TransformError::OutputLimitExceeded {
                        node: node.id,
                        limit,
                    });
                }
                output.extend_from_slice(&member);
            }
            output
        }
        Op::Zlib => inflate::zlib_decompress(data)
            .map_err(|error| invalid(node, format!("zlib: {error}")))?,
        Op::Reverse => {
            let mut output = data.to_vec();
            output.reverse();
            output
        }
        Op::Slice { start, end } => {
            let start = (*start).min(data.len());
            let end = (*end).unwrap_or(data.len()).min(data.len()).max(start);
            data[start..end].to_vec()
        }
        Op::FindReplace { find, replace } => {
            if find.is_empty() {
                return Err(invalid(node, "find text must not be empty"));
            }
            let needle = find.as_bytes();
            let mut output = Vec::with_capacity(data.len());
            let mut position = 0;
            while position < data.len() {
                let window = &data[position..];
                match window
                    .windows(needle.len())
                    .position(|candidate| candidate == needle)
                {
                    Some(offset) => {
                        output.extend_from_slice(&window[..offset]);
                        output.extend_from_slice(replace.as_bytes());
                        position += offset + needle.len();
                    }
                    None => {
                        output.extend_from_slice(window);
                        break;
                    }
                }
            }
            output
        }
        Op::RegexReplace { pattern, replace } => {
            let regex =
                Regex::new(pattern).map_err(|error| invalid(node, format!("regex: {error}")))?;
            let found = regex.find_all_bounded(data, usize::MAX);
            let mut output = Vec::with_capacity(data.len());
            let mut position = 0;
            for range in found {
                if range.start < position || range.end > data.len() {
                    continue;
                }
                output.extend_from_slice(&data[position..range.start]);
                output.extend_from_slice(replace.as_bytes());
                position = range.end;
            }
            output.extend_from_slice(&data[position.min(data.len())..]);
            output
        }
        Op::Hash(algorithm) => algorithm.compute(data).into_bytes(),
        Op::Entropy => {
            let entropy = analysis::entropy_profile(data, 1).mean();
            // A single-symbol block sums to -0.0; report it as plain zero.
            let entropy = if entropy > 0.0 { entropy } else { 0.0 };
            format!("{entropy:.4} bits/byte").into_bytes()
        }
        Op::AesCbcDecrypt { key, iv } => {
            let iv: [u8; 16] = iv
                .as_slice()
                .try_into()
                .map_err(|_| invalid(node, format!("the IV must be 16 bytes, not {}", iv.len())))?;
            let cipher =
                Aes::new(key).map_err(|error| invalid(node, format!("AES key: {error}")))?;
            let mut output = data.to_vec();
            cipher
                .decrypt_cbc(&iv, &mut output)
                .map_err(|error| invalid(node, format!("AES-CBC: {error}")))?;
            output
        }
        Op::Pc1Encrypt { key } => crate::pc1::winhex_encrypt(key, data)
            .map_err(|error| invalid(node, format!("PC1: {error}")))?,
        Op::Pc1Decrypt { key } => crate::pc1::winhex_decrypt(key, data)
            .map_err(|error| invalid(node, format!("PC1: {error}")))?,
        Op::Rot13 => data.iter().map(|&byte| rot13(byte)).collect(),
        Op::ToUpper => data.to_ascii_uppercase(),
        Op::ToLower => data.to_ascii_lowercase(),
    })
}

// ---------------------------------------------------------------------------
// Graph text format
// ---------------------------------------------------------------------------

/// Positional words and `key=value` pairs of one line, quotes respected.
fn parse_fields(line: &str) -> Result<(Vec<String>, Vec<(String, String)>), String> {
    let mut words = Vec::new();
    let mut pairs = Vec::new();
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let start = index;
        while index < bytes.len() && !bytes[index].is_ascii_whitespace() && bytes[index] != b'=' {
            index += 1;
        }
        if start == index {
            return Err("expected a parameter name before '='".into());
        }
        let word = &line[start..index];
        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            let value = if index < bytes.len() && bytes[index] == b'"' {
                let (value, next) = parse_quoted(line, index)?;
                index = next;
                value
            } else {
                let start = index;
                while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                    index += 1;
                }
                line[start..index].to_string()
            };
            pairs.push((word.to_string(), value));
        } else {
            words.push(word.to_string());
        }
    }
    Ok((words, pairs))
}

/// Parse a quoted string starting at `start` (which holds the `"`), returning
/// the unescaped text and the index just past the closing quote.
fn parse_quoted(line: &str, start: usize) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut chars = line[start..].char_indices().peekable();
    chars.next();
    while let Some((offset, c)) = chars.next() {
        match c {
            '"' => return Ok((out, start + offset + 1)),
            '\\' => match chars.next() {
                Some((_, '\\')) => out.push('\\'),
                Some((_, '"')) => out.push('"'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '0')) => out.push('\0'),
                Some((_, 'u')) => {
                    match chars.next() {
                        Some((_, '{')) => {}
                        _ => return Err("expected '{' after \\u".into()),
                    }
                    let mut hex = String::new();
                    let mut closed = false;
                    for (_, c) in chars.by_ref() {
                        match c {
                            '}' => {
                                closed = true;
                                break;
                            }
                            c if c.is_ascii_hexdigit() => hex.push(c),
                            _ => return Err("invalid \\u escape".into()),
                        }
                    }
                    if !closed || hex.is_empty() {
                        return Err("invalid \\u escape".into());
                    }
                    let value = u32::from_str_radix(&hex, 16).map_err(|_| "invalid \\u escape")?;
                    out.push(char::from_u32(value).ok_or("invalid \\u escape")?);
                }
                Some((_, other)) => return Err(format!("unknown escape \\{other}")),
                None => return Err("dangling escape at end of line".into()),
            },
            c => out.push(c),
        }
    }
    Err("unterminated quoted string".into())
}

/// Quote text for the graph format, escaping what the parser unescapes.
fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:X}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `key=value` fields of a node line, tracking which were consumed so
/// that unknown ones can be reported.
struct Fields {
    values: BTreeMap<String, String>,
    used: BTreeSet<String>,
}

impl Fields {
    fn new(pairs: Vec<(String, String)>) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        for (key, value) in pairs {
            if values.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate parameter {key:?}"));
            }
        }
        Ok(Self {
            values,
            used: BTreeSet::new(),
        })
    }

    fn take(&mut self, name: &str) -> Option<String> {
        self.used.insert(name.to_string());
        self.values.get(name).cloned()
    }

    fn required(&mut self, name: &str) -> Result<String, String> {
        self.take(name)
            .ok_or_else(|| format!("missing parameter {name:?}"))
    }

    fn finish(self) -> Result<(), String> {
        for key in self.values.keys() {
            if !self.used.contains(key) {
                return Err(format!("unknown parameter {key:?}"));
            }
        }
        Ok(())
    }
}

fn parse_usize(text: &str) -> Result<usize, String> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).map_err(|_| format!("invalid number {text:?}"))
    } else {
        text.parse::<usize>()
            .map_err(|_| format!("invalid number {text:?}"))
    }
}

fn parse_u32(text: &str) -> Result<u32, String> {
    u32::try_from(parse_usize(text)?).map_err(|_| format!("number {text:?} is too large"))
}

fn parse_u8(text: &str) -> Result<u8, String> {
    u8::try_from(parse_usize(text)?).map_err(|_| format!("number {text:?} does not fit in a byte"))
}

fn parse_node_id(text: &str) -> Result<NodeId, String> {
    u32::try_from(parse_usize(text)?).map_err(|_| format!("node id {text:?} is too large"))
}

/// Hex text to bytes, the empty string standing for an empty key.
fn parse_hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    encoding::parse_hex(text).map_err(|error| format!("invalid hex: {error}"))
}

fn text_encoding_name(encoding: TextEncoding) -> &'static str {
    match encoding {
        TextEncoding::Latin1 => "latin1",
        TextEncoding::Latin9 => "latin9",
        TextEncoding::Windows1252 => "windows1252",
        TextEncoding::ExtendedAscii => "cp437",
        TextEncoding::Ebcdic => "cp037",
        TextEncoding::Utf8 => "utf-8",
        TextEncoding::Utf16Le => "utf-16le",
        TextEncoding::Utf16Be => "utf-16be",
        TextEncoding::Utf32Le => "utf-32le",
        TextEncoding::Utf32Be => "utf-32be",
    }
}

fn text_encoding_from_name(name: &str) -> Option<TextEncoding> {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    Some(match normalized.as_str() {
        "latin1" | "iso88591" | "l1" => TextEncoding::Latin1,
        "latin9" | "iso885915" | "l9" => TextEncoding::Latin9,
        "windows1252" | "cp1252" | "ansi" => TextEncoding::Windows1252,
        "cp437" | "extendedascii" | "ibm437" | "dos" => TextEncoding::ExtendedAscii,
        "cp037" | "ebcdic" | "ibm037" => TextEncoding::Ebcdic,
        "utf8" => TextEncoding::Utf8,
        "utf16le" => TextEncoding::Utf16Le,
        "utf16be" => TextEncoding::Utf16Be,
        "utf32le" => TextEncoding::Utf32Le,
        "utf32be" => TextEncoding::Utf32Be,
        _ => return None,
    })
}

fn algorithm_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Crc16 => "crc16",
        Algorithm::Crc32 => "crc32",
        Algorithm::Adler32 => "adler32",
        Algorithm::Md5 => "md5",
        Algorithm::Sha1 => "sha1",
        Algorithm::Sha256 => "sha256",
        Algorithm::Sha512 => "sha512",
        Algorithm::Sha3_256 => "sha3_256",
        Algorithm::Sha3_512 => "sha3_512",
        Algorithm::Blake2b512 => "blake2b512",
        Algorithm::Ripemd160 => "ripemd160",
    }
}

fn algorithm_from_name(name: &str) -> Option<Algorithm> {
    let normalized: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    Some(match normalized.as_str() {
        "crc16" | "crc16xmodem" => Algorithm::Crc16,
        "crc32" | "crc32ieee" => Algorithm::Crc32,
        "adler32" => Algorithm::Adler32,
        "md5" => Algorithm::Md5,
        "sha1" => Algorithm::Sha1,
        "sha256" => Algorithm::Sha256,
        "sha512" => Algorithm::Sha512,
        "sha3256" => Algorithm::Sha3_256,
        "sha3512" => Algorithm::Sha3_512,
        "blake2b512" | "blake2b" => Algorithm::Blake2b512,
        "ripemd160" => Algorithm::Ripemd160,
        _ => return None,
    })
}

fn parse_node_line(rest: &str) -> Result<Processor, String> {
    let (words, pairs) = parse_fields(rest)?;
    let mut words = words.into_iter();
    let id = words.next().ok_or("missing node id")?;
    let operation_name = words.next().ok_or("missing operation name")?;
    if let Some(extra) = words.next() {
        return Err(format!("unexpected word {extra:?}"));
    }
    let id = parse_node_id(&id)?;
    let mut fields = Fields::new(pairs)?;
    let input = match fields.take("input") {
        Some(value) => Some(parse_node_id(&value)?),
        None => None,
    };
    let limit = match fields.take("limit") {
        Some(value) => Some(parse_usize(&value)?),
        None => None,
    };
    let operation = parse_operation(&operation_name, &mut fields)?;
    fields.finish()?;
    let mut processor = Processor::new(id, operation);
    processor.input = input;
    processor.params.output_limit = limit;
    Ok(processor)
}

fn parse_operation(name: &str, fields: &mut Fields) -> Result<Operation, String> {
    Ok(match name {
        "base64_decode" => Operation::Base64Decode,
        "base64_encode" => Operation::Base64Encode,
        "hex_decode" => Operation::HexDecode,
        "hex_encode" => Operation::HexEncode,
        "url_decode" => Operation::UrlDecode,
        "text_decode" => {
            let encoding = fields.required("encoding")?;
            Operation::TextDecode(
                text_encoding_from_name(&encoding)
                    .ok_or_else(|| format!("unknown text encoding {encoding:?}"))?,
            )
        }
        "xor" => Operation::Xor(parse_u8(&fields.required("value")?)?),
        "rotate" => Operation::Rotate(parse_u32(&fields.required("shift")?)?),
        "bit_reverse" => Operation::BitReverse,
        "add" => Operation::Add(parse_u8(&fields.required("value")?)?),
        "sub" => Operation::Sub(parse_u8(&fields.required("value")?)?),
        "mul" => Operation::Mul(parse_u8(&fields.required("value")?)?),
        "div" => Operation::Div(parse_u8(&fields.required("value")?)?),
        "inflate" => Operation::Inflate,
        "gunzip" => Operation::Gunzip,
        "zlib" => Operation::Zlib,
        "reverse" => Operation::Reverse,
        "slice" => Operation::Slice {
            start: parse_usize(&fields.required("start")?)?,
            end: match fields.take("end") {
                Some(value) => Some(parse_usize(&value)?),
                None => None,
            },
        },
        "find_replace" => Operation::FindReplace {
            find: fields.required("find")?,
            replace: fields.required("replace")?,
        },
        "regex_replace" => Operation::RegexReplace {
            pattern: fields.required("pattern")?,
            replace: fields.required("replace")?,
        },
        "hash" => {
            let algorithm = fields.required("algorithm")?;
            Operation::Hash(
                algorithm_from_name(&algorithm)
                    .ok_or_else(|| format!("unknown hash algorithm {algorithm:?}"))?,
            )
        }
        "entropy" => Operation::Entropy,
        "aes_cbc_decrypt" => Operation::AesCbcDecrypt {
            key: parse_hex_bytes(&fields.required("key")?)?,
            iv: parse_hex_bytes(&fields.required("iv")?)?,
        },
        "pc1_encrypt" => Operation::Pc1Encrypt {
            key: parse_hex_bytes(&fields.required("key")?)?,
        },
        "pc1_decrypt" => Operation::Pc1Decrypt {
            key: parse_hex_bytes(&fields.required("key")?)?,
        },
        "rot13" => Operation::Rot13,
        "to_upper" => Operation::ToUpper,
        "to_lower" => Operation::ToLower,
        other => return Err(format!("unknown operation {other:?}")),
    })
}

/// Offset, hex and text columns as the editor shows them, starting at `offset`.
pub fn editor_display(data: &[u8], offset: usize, bytes_per_row: usize) -> String {
    let bytes_per_row = bytes_per_row.max(1);
    let mut out = String::new();
    for (row, chunk) in data.chunks(bytes_per_row).enumerate() {
        let hex = crate::encoding::format_hex(chunk, true, " ");
        let text: String = chunk
            .iter()
            .map(|&byte| crate::encoding::printable_ascii(byte))
            .collect();
        let width = bytes_per_row * 3 - 1;
        out.push_str(&format!(
            "{:08X}  {hex:<width$}  {text}\n",
            offset + row * bytes_per_row
        ));
    }
    out
}
