//! Hands a caller's signature to liboqs only in a form liboqs can read safely.
//!
//! For SLH-DSA and CROSS, liboqs 0.16.0 reads signature bytes before it
//! checks the signature length. A short or empty slice from the caller would
//! make it read past the caller's memory. An empty Zig slice can also hold a
//! dangling pointer. This file gives liboqs a buffer of the full signature
//! length for every short signature, with the real length passed alongside.
const std = @import("std");
const OqsError = @import("errors.zig").OqsError;

/// Calls `call` with a pointer that is readable for `max` bytes and the real length of `signature`, and returns its verdict.
///
/// A signature longer than `max` returns false and `call` never runs. A
/// signature of exactly `max` bytes is passed as it is, with no copy. A
/// shorter one, including an empty one, is copied to the start of a zeroed
/// scratch buffer of `max` bytes, and the scratch is freed after the call. It
/// is a plain free because a signature is public. Returns `OutOfMemory` if the
/// scratch cannot be allocated.
pub fn verifyWithin(
    allocator: std.mem.Allocator,
    max: usize,
    signature: []const u8,
    context: anytype,
    comptime call: fn (@TypeOf(context), [*]const u8, usize) bool,
) OqsError!bool {
    if (signature.len > max) return false;
    if (signature.len == max) return call(context, signature.ptr, signature.len);
    const scratch = try allocator.alloc(u8, max);
    defer allocator.free(scratch);
    @memset(scratch, 0);
    @memcpy(scratch[0..signature.len], signature);
    return call(context, scratch.ptr, signature.len);
}

// Stands in for the liboqs verify call and records what reaches it.
const Recorder = struct {
    calls: usize = 0,
    pointer: ?[*]const u8 = null,
    length: usize = 0,
    // What the readable max bytes held, kept only when the pointer is not the caller's.
    seen: [max_for_tests]u8 = undefined,
    saw_copy: bool = false,
    caller: [*]const u8,
    verdict: bool = true,

    fn call(self: *Recorder, pointer: [*]const u8, length: usize) bool {
        self.calls += 1;
        self.pointer = pointer;
        self.length = length;
        if (pointer != self.caller) {
            @memcpy(&self.seen, pointer[0..max_for_tests]);
            self.saw_copy = true;
        }
        return self.verdict;
    }
};

const max_for_tests = 32;

// Fills each new allocation with a non-zero byte, so a scratch buffer that is
// not zeroed shows its padding as non-zero.
const PoisonAllocator = struct {
    child: std.mem.Allocator,

    fn allocator(self: *PoisonAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        const result = self.child.rawAlloc(len, alignment, ra) orelse return null;
        @memset(result[0..len], 0xCC);
        return result;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(memory, alignment, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(memory, alignment, new_len, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ra);
    }
};

test "a signature longer than the maximum returns false and the call never runs" {
    const long: [max_for_tests + 1]u8 = @splat(0x11);
    var recorder = Recorder{ .caller = &long };
    try std.testing.expect(!try verifyWithin(std.testing.allocator, max_for_tests, &long, &recorder, Recorder.call));
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);
}

test "a signature of exactly the maximum reaches the call as the caller's own pointer and length, with no copy" {
    const exact: [max_for_tests]u8 = @splat(0x22);
    var recorder = Recorder{ .caller = &exact };
    try std.testing.expect(try verifyWithin(std.testing.allocator, max_for_tests, &exact, &recorder, Recorder.call));
    try std.testing.expectEqual(@as(usize, 1), recorder.calls);
    try std.testing.expectEqual(@as([*]const u8, &exact), recorder.pointer.?);
    try std.testing.expectEqual(@as(usize, max_for_tests), recorder.length);
    try std.testing.expect(!recorder.saw_copy);
}

test "a short signature reaches the call as a private copy with the real length and zero padding up to the maximum" {
    var poison = PoisonAllocator{ .child = std.testing.allocator };
    const short = [_]u8{ 0xAB, 0xCD, 0xEF };
    var recorder = Recorder{ .caller = &short };
    try std.testing.expect(try verifyWithin(poison.allocator(), max_for_tests, &short, &recorder, Recorder.call));
    try std.testing.expectEqual(@as(usize, 1), recorder.calls);
    try std.testing.expect(recorder.saw_copy);
    try std.testing.expectEqual(@as(usize, 3), recorder.length);
    try std.testing.expectEqualSlices(u8, &short, recorder.seen[0..3]);
    const zeros: [max_for_tests - 3]u8 = @splat(0);
    try std.testing.expectEqualSlices(u8, &zeros, recorder.seen[3..]);
}

test "an empty signature reaches the call as a private zero buffer with length 0" {
    var poison = PoisonAllocator{ .child = std.testing.allocator };
    const empty: []const u8 = &.{};
    var recorder = Recorder{ .caller = empty.ptr };
    try std.testing.expect(try verifyWithin(poison.allocator(), max_for_tests, empty, &recorder, Recorder.call));
    try std.testing.expect(recorder.saw_copy);
    try std.testing.expectEqual(@as(usize, 0), recorder.length);
    const zeros: [max_for_tests]u8 = @splat(0);
    try std.testing.expectEqualSlices(u8, &zeros, &recorder.seen);
}

test "the verdict of the call is returned as it is, true or false" {
    const short = [_]u8{1};
    var recorder = Recorder{ .caller = &short, .verdict = false };
    try std.testing.expect(!try verifyWithin(std.testing.allocator, max_for_tests, &short, &recorder, Recorder.call));
    recorder.verdict = true;
    try std.testing.expect(try verifyWithin(std.testing.allocator, max_for_tests, &short, &recorder, Recorder.call));
}

test "a scratch buffer that cannot be allocated returns OutOfMemory and the call never runs" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const short = [_]u8{1};
    var recorder = Recorder{ .caller = &short };
    try std.testing.expectError(OqsError.OutOfMemory, verifyWithin(failing.allocator(), max_for_tests, &short, &recorder, Recorder.call));
    try std.testing.expectEqual(@as(usize, 0), recorder.calls);
}
