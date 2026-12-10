// rust-skia's Android binaries reference this libc++ private ABI symbol, but
// recent NDK shared libraries no longer export it. Keep the tiny ABI surface
// local to Dune instead of pinning an obsolete NDK runtime.
namespace std {
inline namespace __ndk1 {
__SIZE_TYPE__ __hash_memory(const void* data, __SIZE_TYPE__ size) {
    const auto* bytes = static_cast<const unsigned char*>(data);
    __UINT64_TYPE__ hash = 14695981039346656037ULL;
    for (__SIZE_TYPE__ index = 0; index < size; ++index) {
        hash ^= bytes[index];
        hash *= 1099511628211ULL;
    }
    return static_cast<__SIZE_TYPE__>(hash);
}
} // namespace __ndk1
} // namespace std
