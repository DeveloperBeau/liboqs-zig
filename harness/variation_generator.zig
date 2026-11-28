//! The seeded generator of the inputs of the parity variations.
const std = @import("std");

/// SplitMix64, with the constants and the draw order of the liboqs-rust
/// parity tool, so the three ports agree on what a variation is.
///
/// The inputs of a variation depend only on the run seed, the algorithm name
/// and the case number. A case gives the same inputs in any shard and in any
/// order.
pub const VariationGenerator = struct {
    state: u64,

    /// Makes a generator that starts from `seed`.
    pub fn init(seed: u64) VariationGenerator {
        return .{ .state = seed };
    }

    /// Makes the generator of one case of one algorithm.
    ///
    /// The FNV-1a hash of the name keeps the cases of two algorithms apart.
    /// The case number is mixed into the first word, so the cases of one
    /// algorithm start apart too.
    pub fn forCase(run_seed: u64, algorithm: []const u8, case_number: u64) VariationGenerator {
        var name_hash: u64 = 0xCBF2_9CE4_8422_2325;
        for (algorithm) |byte| {
            name_hash = (name_hash ^ byte) *% 0x0000_0100_0000_01B3;
        }
        var seeded = VariationGenerator.init(run_seed ^ name_hash);
        const mixed = seeded.nextWord() ^ (case_number *% 0x9E37_79B9_7F4A_7C15);
        return VariationGenerator.init(mixed);
    }

    /// The next 64 bits.
    pub fn nextWord(self: *VariationGenerator) u64 {
        self.state +%= 0x9E37_79B9_7F4A_7C15;
        var word = self.state;
        word = (word ^ (word >> 30)) *% 0xBF58_476D_1CE4_E5B9;
        word = (word ^ (word >> 27)) *% 0x94D0_49BB_1331_11EB;
        return word ^ (word >> 31);
    }

    /// A number below `bound`, which must not be zero.
    pub fn below(self: *VariationGenerator, bound: u64) u64 {
        std.debug.assert(bound > 0);
        return self.nextWord() % bound;
    }

    /// Fills `out` with the next bytes: each word gives eight bytes, least
    /// significant first, and the last word is cut to fit.
    pub fn fill(self: *VariationGenerator, out: []u8) void {
        var at: usize = 0;
        while (at < out.len) : (at += 8) {
            const word = std.mem.toBytes(std.mem.nativeToLittle(u64, self.nextWord()));
            const take = @min(8, out.len - at);
            @memcpy(out[at..][0..take], word[0..take]);
        }
    }

    /// An owned slice of `length` random bytes.
    pub fn bytes(self: *VariationGenerator, allocator: std.mem.Allocator, length: usize) std.mem.Allocator.Error![]u8 {
        const out = try allocator.alloc(u8, length);
        self.fill(out);
        return out;
    }

    /// A 48-byte entropy input for the KAT generator.
    pub fn entropy(self: *VariationGenerator) [48]u8 {
        var out: [48]u8 = undefined;
        self.fill(&out);
        return out;
    }

    /// An owned copy of `original`, which must not be empty, with one random bit changed.
    pub fn withChangedBit(self: *VariationGenerator, allocator: std.mem.Allocator, original: []const u8) std.mem.Allocator.Error![]u8 {
        const bit: usize = @intCast(self.below(8 * @as(u64, original.len)));
        const changed = try allocator.dupe(u8, original);
        changed[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        return changed;
    }

    /// The length of a variation message. It is empty in one case of eight,
    /// else short, medium or long, up to 9280 bytes.
    pub fn messageLength(self: *VariationGenerator) usize {
        return switch (self.below(8)) {
            0 => 0,
            1...3 => 1 + @as(usize, @intCast(self.below(64))),
            4...6 => 65 + @as(usize, @intCast(self.below(1024))),
            else => 1089 + @as(usize, @intCast(self.below(8192))),
        };
    }

    /// True when a signature variation uses the context form of signing and
    /// verification. That is always for a non-empty context, and in one case
    /// of two for the empty context.
    pub fn usesContextForm(self: *VariationGenerator, context_length: usize) bool {
        return context_length > 0 or self.below(2) == 0;
    }

    /// The length of a variation context string. A scheme with context
    /// support gets 0 to 255 bytes, empty in one case of four. A scheme
    /// without it gets an empty context, except in one case of eight, where
    /// it gets 1 to 32 bytes that both sides must refuse.
    pub fn contextLength(self: *VariationGenerator, is_supported: bool) usize {
        if (is_supported) {
            if (self.below(4) == 0) return 0;
            return 1 + @as(usize, @intCast(self.below(255)));
        }
        if (self.below(8) == 0) return 1 + @as(usize, @intCast(self.below(32)));
        return 0;
    }
};
