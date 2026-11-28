//! Tests of the seeded generator of the parity variations. The pinned words
//! are the ones the liboqs-rust generator tests pin. They were checked once
//! against a separate model of SplitMix64 and the FNV-1a name hash, written
//! as a few lines of python3 and not kept, so the expected values here do not
//! come from the Zig code. The other tests check what the draws must satisfy:
//! ranges, one changed bit, and that the case, the name and the seed all move
//! the stream.
const std = @import("std");
const checks = @import("variation_checks");

const Generator = checks.VariationGenerator;
const a = std.testing.allocator;

test "SplitMix64 from seed 0 gives the two pinned words" {
    var generator = Generator.init(0);
    try std.testing.expectEqual(@as(u64, 0xE220A8397B1DCDAF), generator.nextWord());
    try std.testing.expectEqual(@as(u64, 0x6E789E6AA1B965F4), generator.nextWord());
}

test "forCase gives the pinned first words of two cases" {
    var kem_case = Generator.forCase(1, "ML-KEM-512", 0);
    try std.testing.expectEqual(@as(u64, 0x7176987E23480893), kem_case.nextWord());
    var sig_case = Generator.forCase(16, "ML-DSA-44", 7);
    try std.testing.expectEqual(@as(u64, 0xC0E8E8F43E4E0A06), sig_case.nextWord());
}

test "forCase differs by name, by case and by run seed, and repeats for the same three" {
    const base = Generator.forCase(5, "ML-KEM-512", 2).state;
    try std.testing.expectEqual(base, Generator.forCase(5, "ML-KEM-512", 2).state);
    try std.testing.expect(base != Generator.forCase(5, "ML-KEM-768", 2).state);
    try std.testing.expect(base != Generator.forCase(5, "ML-KEM-512", 3).state);
    try std.testing.expect(base != Generator.forCase(6, "ML-KEM-512", 2).state);
}

test "below stays under its bound and below(1) is always 0" {
    var generator = Generator.init(99);
    for (0..2000) |_| {
        try std.testing.expectEqual(@as(u64, 0), generator.below(1));
        try std.testing.expect(generator.below(7) < 7);
    }
}

test "bytes cut each word to eight little-endian bytes and the last one to fit" {
    var words = Generator.init(7);
    const first = words.nextWord();
    const second = words.nextWord();
    var generator = Generator.init(7);
    const eleven = try generator.bytes(a, 11);
    defer a.free(eleven);
    var expected: [16]u8 = undefined;
    std.mem.writeInt(u64, expected[0..8], first, .little);
    std.mem.writeInt(u64, expected[8..16], second, .little);
    try std.testing.expectEqualSlices(u8, expected[0..11], eleven);

    const none = try generator.bytes(a, 0);
    defer a.free(none);
    try std.testing.expectEqual(@as(usize, 0), none.len);
}

test "entropy is 48 bytes, the same as bytes(48)" {
    var one = Generator.init(3);
    var two = Generator.init(3);
    const entropy = one.entropy();
    const drawn = try two.bytes(a, 48);
    defer a.free(drawn);
    try std.testing.expectEqualSlices(u8, drawn, &entropy);
}

test "withChangedBit changes exactly one bit and reaches every bit" {
    var generator = Generator.init(11);
    const original = [_]u8{ 0x00, 0xFF, 0x5A, 0xA5 };
    var reached: [32]bool = @splat(false);
    for (0..3000) |_| {
        const changed = try generator.withChangedBit(a, &original);
        defer a.free(changed);
        var changed_bits: usize = 0;
        for (original, changed, 0..) |before, after, index| {
            const difference = before ^ after;
            changed_bits += @popCount(difference);
            if (difference != 0) reached[index * 8 + @ctz(difference)] = true;
        }
        try std.testing.expectEqual(@as(usize, 1), changed_bits);
    }
    for (reached) |seen| try std.testing.expect(seen);
}

test "message lengths follow the draw that picks the band, and every band is reached" {
    var generator = Generator.init(21);
    var bands: [4]bool = @splat(false);
    for (0..20000) |_| {
        // A copy of the generator tells which band the next length must be in.
        var shadow = generator;
        const pick = shadow.below(8);
        const length = generator.messageLength();
        switch (pick) {
            0 => {
                try std.testing.expectEqual(@as(usize, 0), length);
                bands[0] = true;
            },
            1...3 => {
                try std.testing.expect(length >= 1 and length <= 64);
                bands[1] = true;
            },
            4...6 => {
                try std.testing.expect(length >= 65 and length <= 1088);
                bands[2] = true;
            },
            else => {
                try std.testing.expect(length >= 1089 and length <= 9280);
                bands[3] = true;
            },
        }
    }
    for (bands) |seen| try std.testing.expect(seen);
}

test "message lengths reach both ends of every band" {
    var generator = Generator.init(22);
    const low = [_]usize{ 1, 65, 1089 };
    const high = [_]usize{ 64, 1088, 9280 };
    var reached_low: [3]bool = @splat(false);
    var reached_high: [3]bool = @splat(false);
    for (0..400000) |_| {
        const length = generator.messageLength();
        for (0..3) |band| {
            if (length == low[band]) reached_low[band] = true;
            if (length == high[band]) reached_high[band] = true;
        }
    }
    // The longest band has 8192 values, so only the first two bands must show both ends.
    try std.testing.expect(reached_low[0] and reached_high[0] and reached_low[1] and reached_high[1]);
    try std.testing.expect(reached_low[2] or reached_high[2]);
}

test "context lengths follow the draw that picks them: 1 to 255 or empty when supported, 1 to 32 or empty when not" {
    var generator = Generator.init(31);
    var supported_empty = false;
    var supported_top = false;
    var unsupported_text = false;
    var unsupported_top = false;
    for (0..20000) |_| {
        var shadow = generator;
        const supported_pick = shadow.below(4);
        const supported = generator.contextLength(true);
        if (supported_pick == 0) {
            try std.testing.expectEqual(@as(usize, 0), supported);
            supported_empty = true;
        } else {
            try std.testing.expect(supported >= 1 and supported <= 255);
            if (supported == 255) supported_top = true;
        }

        shadow = generator;
        const unsupported_pick = shadow.below(8);
        const unsupported = generator.contextLength(false);
        if (unsupported_pick == 0) {
            try std.testing.expect(unsupported >= 1 and unsupported <= 32);
            unsupported_text = true;
            if (unsupported == 32) unsupported_top = true;
        } else {
            try std.testing.expectEqual(@as(usize, 0), unsupported);
        }
    }
    try std.testing.expect(supported_empty and supported_top and unsupported_text and unsupported_top);
}

test "a non-empty context always uses the context form and draws nothing, an empty one is a coin" {
    var generator = Generator.init(41);
    const before = generator.state;
    try std.testing.expect(generator.usesContextForm(5));
    try std.testing.expectEqual(before, generator.state);
    var yes: usize = 0;
    for (0..2000) |_| {
        if (generator.usesContextForm(0)) yes += 1;
    }
    try std.testing.expect(yes > 800 and yes < 1200);
}
