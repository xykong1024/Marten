#include "openssl_context.hpp"

#include <memory>
#include <stdexcept>

#include <openssl/bn.h>

namespace zkfedb::detail {

namespace {

struct BnContextDeleter {
    void operator()(BN_CTX* context) const noexcept {
        BN_CTX_free(context);
    }
};

} // namespace

BN_CTX* openssl_bn_context() {
    thread_local std::unique_ptr<BN_CTX, BnContextDeleter> context{
        BN_CTX_new()};
    if (!context) {
        throw std::runtime_error("OpenSSL: unable to allocate BN_CTX.");
    }
    return context.get();
}

} // namespace zkfedb::detail
