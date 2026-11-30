//! Stand-in for the `runar_frontend` module when this package is built from a
//! fetched copy (F-0022).
//!
//! In the repository, `build.zig` points `runar_frontend` at the compiler's
//! `compilers/zig/src/frontend_api.zig`. That tree is not inside this package
//! (`build.zig.zon` `.paths`), so a `zig fetch` copy does not have it. This
//! file takes its place there, so the rest of the SDK still builds.
//!
//! It deliberately provides nothing. Any use of the frontend, which today
//! means `compileCheckSource` and `compileCheckFile`, stops the build with the
//! message below. A stand-in that compiled and returned "valid" would be a
//! compile check that checks nothing.

comptime {
    @compileError("the Runar compiler frontend is not part of the fetched runar-zig package, " ++
        "so compileCheckSource / compileCheckFile are unavailable in this build. " ++
        "Build inside a checkout of the runar repository (packages/runar-zig next to compilers/zig) to use them.");
}
