//! Comparisons that the variation checks share. Each one records a mismatch
//! with its step and returns `error.VariationMismatch`, and none of them
//! prints key, secret or shared secret bytes. A detail holds lengths, error
//! names and yes or no.
const std = @import("std");
const oqs = @import("oqs");
const VariationMismatch = @import("variation_mismatch.zig").VariationMismatch;

/// The error a comparison returns after it recorded a mismatch.
pub const Failure = VariationMismatch.Failure;

/// Zeroes `bytes`, then frees them. For secret slices.
pub fn wipeFree(allocator: std.mem.Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

/// A copy of `bytes` that is `delta` bytes longer, or shorter when negative, with the new tail zero.
pub fn resized(allocator: std.mem.Allocator, bytes: []const u8, delta: isize) std.mem.Allocator.Error![]u8 {
    const length: usize = @intCast(@as(isize, @intCast(bytes.len)) + delta);
    const out = try allocator.alloc(u8, length);
    @memset(out, 0);
    const shared = @min(length, bytes.len);
    @memcpy(out[0..shared], bytes[0..shared]);
    return out;
}

/// Frees what a result holds: a slice is wiped and freed, a struct gives up
/// each of its fields, and anything else holds no memory. A check calls it on
/// a result it did not expect.
pub fn discard(allocator: std.mem.Allocator, value: anytype) void {
    switch (@typeInfo(@TypeOf(value))) {
        .pointer => wipeFree(allocator, @constCast(value)),
        .@"struct" => |info| inline for (info.field_names) |field_name| discard(allocator, @field(value, field_name)),
        else => {},
    }
}

fn yesNo(value: bool) []const u8 {
    return if (value) "yes" else "no";
}

/// Fails when the two byte strings differ. The detail gives the lengths and
/// that they differ, never a byte.
pub fn requireSameBytes(mismatch: *VariationMismatch, step: []const u8, c_bytes: []const u8, wrapper_bytes: []const u8) Failure!void {
    if (std.mem.eql(u8, c_bytes, wrapper_bytes)) return;
    return mismatch.fail(step, "bytes differ, C length {d}, wrapper length {d}", .{ c_bytes.len, wrapper_bytes.len });
}

/// Fails when the byte strings of the C library and the wrapper differ, or
/// when one side fails and the other does not. `c_result` is null when C
/// failed. Both failing is agreement. The caller frees what it passes in.
pub fn requireAgreement(mismatch: *VariationMismatch, step: []const u8, c_result: ?[]const u8, wrapper_result: anyerror![]u8) Failure!void {
    if (wrapper_result) |wrapper_bytes| {
        const c_bytes = c_result orelse return mismatch.fail(step, "C fails and the wrapper succeeds", .{});
        return requireSameBytes(mismatch, step, c_bytes, wrapper_bytes);
    } else |err| {
        if (c_result != null) return mismatch.fail(step, "C succeeds and the wrapper fails with {s}", .{@errorName(err)});
    }
}

/// Fails unless `result` is the error `expected`. A success is a failure too,
/// and its memory is freed. The expectation is written by hand, since C
/// cannot take a buffer of the wrong length.
pub fn requireRefusal(allocator: std.mem.Allocator, mismatch: *VariationMismatch, step: []const u8, expected: oqs.OqsError, result: anytype) Failure!void {
    if (result) |value| {
        discard(allocator, value);
        return mismatch.fail(step, "the wrapper accepted it, expected {s}", .{@errorName(expected)});
    } else |err| {
        if (err == expected) return;
        return mismatch.fail(step, "the wrapper returned {s}, expected {s}", .{ @errorName(err), @errorName(expected) });
    }
}

/// Fails when the verdict of the wrapper is not the verdict of C. An error of
/// the wrapper is a failure.
pub fn requireSameVerdict(mismatch: *VariationMismatch, step: []const u8, c_verdict: bool, wrapper_verdict: anyerror!bool) Failure!void {
    const verdict = wrapper_verdict catch |err| return mismatch.fail(step, "the wrapper returned {s}, C says {s}", .{ @errorName(err), yesNo(c_verdict) });
    if (verdict == c_verdict) return;
    return mismatch.fail(step, "C says {s} and the wrapper says {s}", .{ yesNo(c_verdict), yesNo(verdict) });
}

/// Fails when C or the wrapper accepts an input that cannot verify. The two
/// verdicts must also be equal, and an error of the wrapper is a failure.
pub fn requireRejection(mismatch: *VariationMismatch, step: []const u8, c_verdict: bool, wrapper_verdict: anyerror!bool) Failure!void {
    const verdict = wrapper_verdict catch |err| return mismatch.fail(step, "the wrapper returned {s}, C says {s}", .{ @errorName(err), yesNo(c_verdict) });
    if (verdict) return mismatch.fail(step, "the wrapper accepted a hostile input, C says {s}", .{yesNo(c_verdict)});
    if (c_verdict) return mismatch.fail(step, "C accepted a hostile input, the wrapper says no", .{});
}

/// Fails when a side that has to succeed did not. Used for the valid input of
/// a case, so a case cannot pass when both sides say no.
pub fn requireAccepted(mismatch: *VariationMismatch, step: []const u8, c_verdict: bool, wrapper_verdict: anyerror!bool) Failure!void {
    const verdict = wrapper_verdict catch |err| return mismatch.fail(step, "the wrapper returned {s}, C says {s}", .{ @errorName(err), yesNo(c_verdict) });
    if (verdict and c_verdict) return;
    return mismatch.fail(step, "a valid input was rejected, C says {s} and the wrapper says {s}", .{ yesNo(c_verdict), yesNo(verdict) });
}

fn freshMismatch() VariationMismatch {
    return VariationMismatch.init("test-algorithm", 3, 0x77);
}

test "requireSameBytes accepts equal bytes and names the step and lengths of different ones" {
    var mismatch = freshMismatch();
    try requireSameBytes(&mismatch, "step one", "abc", "abc");
    try std.testing.expectError(error.VariationMismatch, requireSameBytes(&mismatch, "step two", "abc", "abd"));
    try std.testing.expectEqualStrings("step two", mismatch.step);
    try std.testing.expectEqualStrings("bytes differ, C length 3, wrapper length 3", mismatch.detail());
}

test "a mismatch detail never holds the bytes that differed" {
    var mismatch = freshMismatch();
    const secret_like = "SECRETBYTES";
    try std.testing.expectError(error.VariationMismatch, requireSameBytes(&mismatch, "step", secret_like, "other"));
    try std.testing.expect(std.mem.indexOf(u8, mismatch.detail(), "SECRET") == null);
}

test "requireAgreement accepts equal bytes and a failure on both sides, and rejects every other pair" {
    var mismatch = freshMismatch();
    const a = std.testing.allocator;
    const same = try a.dupe(u8, "xyz");
    defer a.free(same);
    try requireAgreement(&mismatch, "s", "xyz", same);
    try requireAgreement(&mismatch, "s", null, error.DecapsulationFailed);

    try std.testing.expectError(error.VariationMismatch, requireAgreement(&mismatch, "both ok", "xya", same));
    try std.testing.expectError(error.VariationMismatch, requireAgreement(&mismatch, "c fails", null, same));
    try std.testing.expectEqualStrings("c fails", mismatch.step);
    try std.testing.expectError(error.VariationMismatch, requireAgreement(&mismatch, "wrapper fails", "xyz", error.DecapsulationFailed));
    try std.testing.expectEqualStrings("wrapper fails", mismatch.step);
}

test "requireRefusal accepts only the expected error and frees an unexpected success" {
    var mismatch = freshMismatch();
    const a = std.testing.allocator;
    try requireRefusal(a, &mismatch, "s", error.InvalidKeySize, @as(oqs.OqsError![]u8, error.InvalidKeySize));
    try std.testing.expectError(error.VariationMismatch, requireRefusal(a, &mismatch, "other error", error.InvalidKeySize, @as(oqs.OqsError![]u8, error.SignFailed)));
    try std.testing.expectEqualStrings("the wrapper returned SignFailed, expected InvalidKeySize", mismatch.detail());
    const accepted: oqs.OqsError![]u8 = try a.dupe(u8, "secret");
    try std.testing.expectError(error.VariationMismatch, requireRefusal(a, &mismatch, "accepted", error.InvalidKeySize, accepted));
    try std.testing.expectEqualStrings("accepted", mismatch.step);
}

test "requireSameVerdict, requireRejection and requireAccepted tell yes from no" {
    var mismatch = freshMismatch();
    try requireSameVerdict(&mismatch, "s", true, true);
    try requireSameVerdict(&mismatch, "s", false, false);
    try std.testing.expectError(error.VariationMismatch, requireSameVerdict(&mismatch, "differ", true, false));
    try std.testing.expectError(error.VariationMismatch, requireSameVerdict(&mismatch, "error", true, error.InvalidKeySize));

    try requireRejection(&mismatch, "s", false, false);
    try std.testing.expectError(error.VariationMismatch, requireRejection(&mismatch, "both accept", true, true));
    try std.testing.expectEqualStrings("the wrapper accepted a hostile input, C says yes", mismatch.detail());
    try std.testing.expectError(error.VariationMismatch, requireRejection(&mismatch, "wrapper accepts", false, true));
    try std.testing.expectError(error.VariationMismatch, requireRejection(&mismatch, "c accepts", true, false));
    try std.testing.expectEqualStrings("C accepted a hostile input, the wrapper says no", mismatch.detail());

    try requireAccepted(&mismatch, "s", true, true);
    try std.testing.expectError(error.VariationMismatch, requireAccepted(&mismatch, "both reject", false, false));
    try std.testing.expectError(error.VariationMismatch, requireAccepted(&mismatch, "one rejects", true, false));
}

test "resized gives a copy with the new tail zero" {
    const a = std.testing.allocator;
    const longer = try resized(a, "abc", 2);
    defer a.free(longer);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 'a', 'b', 'c', 0, 0 }, longer);
    const shorter = try resized(a, "abc", -1);
    defer a.free(shorter);
    try std.testing.expectEqualStrings("ab", shorter);
}
