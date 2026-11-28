//! Variation harness: compares the Zig wrapper with the raw C library over
//! seeded variations and hostile inputs, for every enabled KEM and stateless
//! signature scheme.
//!
//! The base case of `zref` and `cref` is one fixed input. This harness runs
//! several cases per algorithm, each from a generator seeded by the run seed,
//! the algorithm name and the case number, as the liboqs-rust parity tool does.
//! The checks are in `variation_checks.zig`.
//!
//! `tools/run-shards.sh variation` runs it in shards. OQS_SHARD and OQS_TOTAL
//! pick the algorithms whose index modulo the total is the shard. Each case
//! seeds the liboqs KAT generator itself, so a case gives the same result in
//! any shard. A shard prints one line per algorithm it finished, then a
//! settings line and a registry line. `tools/variations.sh` merges them and
//! fails when the counts do not match.
//!
//! OQS_VARIATION_CASES is the number of cases per algorithm. OQS_VARIATION_SEED
//! is the run seed, decimal or with 0x. OQS_VARIATION_ONLY, a comma separated
//! list of algorithm names, runs just those, to try the harness itself. The
//! registry line then counts only the names on the list and says FILTERED, and
//! a name that is not enabled fails the run.
const std = @import("std");
const oqs = @import("oqs");
const checks = @import("variation_checks");

// libc getenv (the exe links libc via cliboqs); std's env API churned in 0.16.
extern "c" fn getenv(name: [*:0]const u8) ?[*:0]const u8;

/// The default run seed, the same one the liboqs-rust parity tool uses.
const default_seed: u64 = 0x0016_0000_4F51_5300;

/// The cases per algorithm when OQS_VARIATION_CASES is not set. liboqs-rust
/// runs 100 to 1000. One case costs about as much as the base case, and the
/// slow SLH-DSA and Classic McEliece sets make one case for all 262 algorithms
/// about 20 minutes on two loaded shards, so the default is the floor of one.
const default_cases: u64 = 1;

fn envUsize(name: [*:0]const u8, default: usize) usize {
    const p = getenv(name) orelse return default;
    return std.fmt.parseInt(usize, std.mem.span(p), 10) catch default;
}

fn envCases() u64 {
    const p = getenv("OQS_VARIATION_CASES") orelse return default_cases;
    const cases = std.fmt.parseInt(u64, std.mem.span(p), 10) catch return default_cases;
    return if (cases == 0) default_cases else cases;
}

fn envSeed() u64 {
    const p = getenv("OQS_VARIATION_SEED") orelse return default_seed;
    return std.fmt.parseInt(u64, std.mem.span(p), 0) catch default_seed;
}

// The names on OQS_VARIATION_ONLY, or null when it is not set.
fn onlyList() ?[]const u8 {
    const p = getenv("OQS_VARIATION_ONLY") orelse return null;
    return std.mem.span(p);
}

fn wanted(only: ?[]const u8, name: []const u8) bool {
    const list = only orelse return true;
    var it = std.mem.tokenizeScalar(u8, list, ',');
    while (it.next()) |item| {
        if (std.mem.eql(u8, item, name)) return true;
    }
    return false;
}

// Prints the one-line report of a mismatch on stderr and ends the process.
fn reportAndExit(mismatch: *const checks.VariationMismatch) noreturn {
    var buffer: [1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    mismatch.write(&writer) catch {};
    std.debug.print("{s}", .{writer.buffered()});
    std.process.exit(1);
}

pub fn main() !void {
    const io = std.Io.Threaded.global_single_threaded.io();
    var buf: [4096]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &fw.interface;

    @setEvalBranchQuota(100000);

    var da: std.heap.DebugAllocator(.{}) = .init;
    defer _ = da.deinit();
    const allocator = da.allocator();

    const shard = envUsize("OQS_SHARD", 0);
    const total = @max(envUsize("OQS_TOTAL", 1), 1);
    const seed = envSeed();
    const cases = envCases();
    std.debug.print("variation seed 0x{x}, {d} cases per algorithm, shard {d} of {d}\n", .{ seed, cases, shard, total });

    const only = onlyList();
    var index: usize = 0;
    var registry_kems: usize = 0;
    var registry_sigs: usize = 0;
    var mismatch = checks.VariationMismatch.init("", 0, seed);

    // Drive the Zig side from the typed registry, like zref, so the typed API is what is checked.
    inline for (@typeInfo(oqs.kem).@"struct".decl_names) |decl_name| {
        const T = @field(oqs.kem, decl_name);
        if (wanted(only, T.algorithm_name)) {
            registry_kems += 1;
            if (index % total == shard) {
                std.debug.print("  variation[{d}] KEM {s}\n", .{ shard, T.algorithm_name });
                const ops = checks.VariationKemOperations.forTyped(T);
                for (0..cases) |case_number| {
                    checks.checkKemCase(allocator, ops, seed, case_number, &mismatch) catch |err| switch (err) {
                        error.VariationMismatch => reportAndExit(&mismatch),
                        error.OutOfMemory => return err,
                    };
                }
                try w.print("KEM {s}\n", .{T.algorithm_name});
            }
        }
        index += 1;
    }
    inline for (@typeInfo(oqs.sig).@"struct".decl_names) |decl_name| {
        const T = @field(oqs.sig, decl_name);
        if (wanted(only, T.algorithm_name)) {
            registry_sigs += 1;
            if (index % total == shard) {
                std.debug.print("  variation[{d}] SIG {s}\n", .{ shard, T.algorithm_name });
                const ops = checks.VariationSigOperations.forTyped(T);
                for (0..cases) |case_number| {
                    checks.checkSigCase(allocator, ops, seed, case_number, &mismatch) catch |err| switch (err) {
                        error.VariationMismatch => reportAndExit(&mismatch),
                        error.OutOfMemory => return err,
                    };
                }
                try w.print("SIG {s}\n", .{T.algorithm_name});
            }
        }
        index += 1;
    }

    // A name on the list that no algorithm has would make a filtered run look complete.
    if (only) |list| {
        var names = std.mem.tokenizeScalar(u8, list, ',');
        while (names.next()) |item| {
            if (!oqs.Registry.isKemEnabled(item) and !oqs.Registry.isSigEnabled(item)) {
                std.debug.print("VARIATION FAILED: OQS_VARIATION_ONLY names {s}, which is not an enabled algorithm\n", .{item});
                std.process.exit(1);
            }
        }
    }

    try w.print("SETTINGS {d} 0x{x}\n", .{ cases, seed });
    // What the registry lists, so the script can tell a skipped algorithm from a short list.
    if (only == null) {
        try w.print("REGISTRY {d} {d}\n", .{ oqs.Registry.enabledKemCount(), oqs.Registry.enabledSigCount() });
    } else {
        try w.print("REGISTRY {d} {d} FILTERED\n", .{ registry_kems, registry_sigs });
    }
    try fw.flush();
}
