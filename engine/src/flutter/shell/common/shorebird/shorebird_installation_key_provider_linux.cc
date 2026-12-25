// Copyright 2026 The Flutter Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "flutter/shell/common/shorebird/shorebird_installation_key_provider.h"

#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <string_view>
#include <utility>

#include "flutter/fml/unique_fd.h"
#include "openssl/bn.h"
#include "openssl/bytestring.h"
#include "openssl/dh.h"
#include "openssl/ec_key.h"
#include "openssl/ecdsa.h"
#include "openssl/evp.h"
#include "openssl/hkdf.h"
#include "openssl/nid.h"
#include "openssl/rand.h"
#include "openssl/sha.h"

namespace flutter::shorebird {
namespace {

constexpr char kService[] = "org.freedesktop.secrets";
constexpr char kServicePath[] = "/org/freedesktop/secrets";
constexpr char kServiceInterface[] = "org.freedesktop.Secret.Service";
constexpr char kCollectionInterface[] = "org.freedesktop.Secret.Collection";
constexpr char kItemInterface[] = "org.freedesktop.Secret.Item";
constexpr char kContentType[] = "application/octet-stream";

bool IsAcceptedSecretContentType(std::string_view content_type) {
  // Secret Service backends such as gnome-keyring-daemon do not persist
  // per-item MIME content types and return "text/plain" (or
  // "text/plain; charset=utf8") even for binary secrets stored with
  // "application/octet-stream". Decrypted bytes are still bound to the
  // session, context prefix, and strict PKCS#8 / 32-byte key parsers.
  return content_type == kContentType || content_type == "text/plain" ||
         content_type == "text/plain; charset=utf8";
}
constexpr char kInstallDomain[] = "open-shorebird.installation.v3:";
constexpr char kMarkerFile[] = "identity";
constexpr char kMarkerVersion[] = "SHOREBIRD-LINUX-SECRET-SERVICE-SOFTWARE-1";
constexpr int kCallTimeoutMs = 2000;
constexpr size_t kAliasSize = 32;
constexpr size_t kBlockSize = 16;
constexpr size_t kMaxSecretSize = 512;

using Alias = std::array<uint8_t, kAliasSize>;
using MarkerBytes =
    std::array<uint8_t, sizeof(kMarkerVersion) + kAliasSize +
                            InstallationPublicPoint{}.size()>;

template <size_t Size>
struct SecretBytes {
  ~SecretBytes() { CleanseInstallationSecret(bytes.data(), bytes.size()); }
  std::array<uint8_t, Size> bytes{};
};

struct VariantUnref {
  void operator()(GVariant* value) const { g_variant_unref(value); }
};
using Variant = std::unique_ptr<GVariant, VariantUnref>;

struct ConnectionUnref {
  void operator()(GDBusConnection* connection) const {
    g_object_unref(connection);
  }
};
using Connection = std::unique_ptr<GDBusConnection, ConnectionUnref>;

struct Marker {
  Alias alias{};
  InstallationPublicPoint point{};
};

std::string Hex(const uint8_t* data, size_t size) {
  constexpr char kDigits[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(2 * size);
  for (size_t i = 0; i < size; ++i) {
    hex.push_back(kDigits[data[i] >> 4]);
    hex.push_back(kDigits[data[i] & 15]);
  }
  return hex;
}

std::string ScopeHash(std::string_view scope) {
  std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
  SHA256(reinterpret_cast<const uint8_t*>(scope.data()), scope.size(),
         digest.data());
  return Hex(digest.data(), digest.size());
}

bool ValidHandle(std::string_view handle) {
  return handle.size() == 64 &&
         handle.find_first_not_of("0123456789abcdef") == handle.npos;
}

fml::UniqueFD OpenChildDirectory(int parent,
                                 const char* name,
                                 bool create,
                                 bool private_directory) {
  fml::UniqueFD result(
      openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
  if (!result.is_valid() && errno == ENOENT && create &&
      (mkdirat(parent, name, 0700) == 0 || errno == EEXIST)) {
    result.reset(
        openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (!result.is_valid() || fsync(parent) != 0) {
      return {};
    }
  }
  struct stat info {};
  if (!result.is_valid() || fstat(result.get(), &info) != 0) {
    return {};
  }
  if (private_directory) {
    if (info.st_uid != geteuid() || (info.st_mode & 0777) != 0700) {
      return {};
    }
  } else if ((info.st_uid != 0 && info.st_uid != geteuid()) ||
             ((info.st_mode & 0022) != 0 &&
              !(info.st_uid == 0 && (info.st_mode & S_ISVTX) != 0))) {
    return {};
  }
  return result;
}

fml::UniqueFD OpenMarkerDirectory(const std::string& scope, bool create) {
  // The XDG cache is local and disposable. A lost marker needs enrollment,
  // even when the updater's public files and the OS keyring still exist.
  std::string_view cache(g_get_user_cache_dir());
  if (cache.size() < 2 || cache.front() != '/') {
    return {};
  }
  fml::UniqueFD current(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  cache.remove_prefix(1);
  while (!cache.empty() && current.is_valid()) {
    const auto end = cache.find('/');
    const std::string name(cache.substr(0, end));
    cache.remove_prefix(end == cache.npos ? cache.size() : end + 1);
    if (name.empty()) {
      continue;
    }
    if (name == "." || name == "..") {
      return {};
    }
    current = OpenChildDirectory(current.get(), name.c_str(), create, false);
  }
  struct stat cache_info {};
  if (!current.is_valid() || fstat(current.get(), &cache_info) != 0 ||
      cache_info.st_uid != geteuid()) {
    return {};
  }
  auto root = OpenChildDirectory(current.get(), "shorebird-installation-v3",
                                 create, true);
  if (!root.is_valid()) {
    return {};
  }
  auto directory = OpenChildDirectory(root.get(), scope.c_str(), create, true);
  if (!directory.is_valid() || flock(directory.get(), LOCK_EX) != 0) {
    return {};
  }
  return directory;
}

bool Transfer(int fd, uint8_t* bytes, size_t size, bool write_bytes) {
  while (size != 0) {
    const ssize_t count =
        write_bytes ? write(fd, bytes, size) : read(fd, bytes, size);
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count <= 0) {
      return false;
    }
    bytes += static_cast<size_t>(count);
    size -= static_cast<size_t>(count);
  }
  return true;
}

enum class MarkerState { kMissing, kInvalid, kPresent };

MarkerState ReadMarker(int directory, Marker& marker) {
  fml::UniqueFD file(openat(directory, kMarkerFile,
                            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  if (!file.is_valid()) {
    return errno == ENOENT ? MarkerState::kMissing : MarkerState::kInvalid;
  }
  struct stat info {};
  MarkerBytes bytes{};
  if (fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode) ||
      info.st_uid != geteuid() || (info.st_mode & 0777) != 0600 ||
      info.st_nlink != 1 || info.st_size != static_cast<off_t>(bytes.size()) ||
      !Transfer(file.get(), bytes.data(), bytes.size(), false) ||
      memcmp(bytes.data(), kMarkerVersion, sizeof(kMarkerVersion)) != 0) {
    return MarkerState::kInvalid;
  }
  const auto cursor = bytes.begin() + sizeof(kMarkerVersion);
  std::copy_n(cursor, marker.alias.size(), marker.alias.begin());
  std::copy_n(cursor + marker.alias.size(), marker.point.size(),
              marker.point.begin());
  return ValidateInstallationPoint(marker.point) ? MarkerState::kPresent
                                                  : MarkerState::kInvalid;
}

bool CommitMarker(int directory, const Marker& marker) {
  const auto temporary =
      "identity." + Hex(marker.alias.data(), marker.alias.size());
  fml::UniqueFD file(openat(directory, temporary.c_str(),
                            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                            0600));
  if (!file.is_valid()) {
    return false;
  }
  MarkerBytes bytes{};
  std::copy_n(kMarkerVersion, sizeof(kMarkerVersion), bytes.begin());
  const auto cursor = bytes.begin() + sizeof(kMarkerVersion);
  std::copy(marker.alias.begin(), marker.alias.end(), cursor);
  std::copy(marker.point.begin(), marker.point.end(),
            cursor + marker.alias.size());
  // The directory lock covers the missing-marker check and this rename.
  const bool committed =
      fchmod(file.get(), 0600) == 0 &&
      Transfer(file.get(), bytes.data(), bytes.size(), true) &&
      fsync(file.get()) == 0 &&
      renameat(directory, temporary.c_str(), directory, kMarkerFile) == 0;
  if (!committed) {
    unlinkat(directory, temporary.c_str(), 0);
    return false;
  }
  return fsync(directory) == 0;
}

GVariant* ByteArray(const uint8_t* data, size_t size) {
  return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, data, size, 1);
}

GVariant* Attributes(const std::string& context) {
  GVariantBuilder attributes;
  g_variant_builder_init(&attributes, G_VARIANT_TYPE("a{ss}"));
  // Attributes are public indexes. The complete context is also inside
  // the protected item and checked independently on every read.
  const auto index = ScopeHash(context);
  g_variant_builder_add(&attributes, "{ss}", "shorebird-v3", index.c_str());
  return g_variant_builder_end(&attributes);
}

enum class ItemState { kUnavailable, kMissing, kPresent };

// Secret Service protects these software keys within the current user's login
// session. The logged-in user and their keyring backend are in the trust
// boundary, including any other process the backend grants access.
class SecretSession {
 public:
  ~SecretSession() {
    if (!session_.empty()) {
      Call(session_.c_str(), "org.freedesktop.Secret.Session", "Close", nullptr,
           "()");
    }
  }

  bool Connect() {
    // The updater requires an active Secret Service on the local Unix login
    // bus, with the user's persistent collection already unlocked.
    const char* address = g_getenv("DBUS_SESSION_BUS_ADDRESS");
    if (!address || !std::string_view(address).starts_with("unix:") ||
        std::strchr(address, ';')) {
      return false;
    }
    connection_.reset(g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, nullptr));
    if (!connection_) {
      return false;
    }
    const auto owner = BusCall("GetNameOwner", g_variant_new("(s)", kService),
                               "(s)");
    if (!owner) {
      return false;
    }
    const char* name = nullptr;
    g_variant_get(owner.get(), "(&s)", &name);
    if (!g_dbus_is_unique_name(name)) {
      return false;
    }
    owner_ = name;
    const auto uid = BusCall("GetConnectionUnixUser",
                             g_variant_new("(s)", owner_.c_str()), "(u)");
    if (!uid) {
      return false;
    }
    guint32 service_uid = 0;
    g_variant_get(uid.get(), "(u)", &service_uid);
    if (service_uid != geteuid()) {
      return false;
    }
    collection_ = ReadAlias("default");
    const auto session_collection = ReadAlias("session");
    if (collection_.empty() || collection_ == "/" ||
        session_collection.empty() || collection_ == session_collection) {
      return false;
    }
    const auto locked = Call(
        collection_.c_str(), "org.freedesktop.DBus.Properties", "Get",
        g_variant_new("(ss)", kCollectionInterface, "Locked"), "(v)");
    if (!locked) {
      return false;
    }
    GVariant* value = nullptr;
    g_variant_get(locked.get(), "(v)", &value);
    const Variant locked_value(value);
    return g_variant_is_of_type(locked_value.get(), G_VARIANT_TYPE_BOOLEAN) &&
           !g_variant_get_boolean(locked_value.get()) && OpenEncryptedSession();
  }

  ItemState Find(const std::string& context, std::string& item) const {
    const auto found = Call(kServicePath, kServiceInterface, "SearchItems",
                            g_variant_new("(@a{ss})", Attributes(context)),
                            "(aoao)");
    if (!found) {
      return ItemState::kUnavailable;
    }
    const Variant unlocked(g_variant_get_child_value(found.get(), 0));
    const Variant locked(g_variant_get_child_value(found.get(), 1));
    if (g_variant_n_children(locked.get()) != 0) {
      return ItemState::kUnavailable;
    }
    const size_t count = g_variant_n_children(unlocked.get());
    if (count == 0) {
      return ItemState::kMissing;
    }
    if (count != 1) {
      return ItemState::kUnavailable;
    }
    const Variant path(g_variant_get_child_value(unlocked.get(), 0));
    item = g_variant_get_string(path.get(), nullptr);
    return IsItemPath(item) ? ItemState::kPresent : ItemState::kUnavailable;
  }

  bool Read(const std::string& item,
            const std::string& context,
            SecretBytes<kMaxSecretSize>& output,
            size_t& data_size) const {
    const auto reply = Call(item.c_str(), kItemInterface, "GetSecret",
                            g_variant_new("(o)", session_.c_str()), "((oayays))");
    if (!reply) {
      return false;
    }
    const Variant secret(g_variant_get_child_value(reply.get(), 0));
    const char* session = nullptr;
    const char* content_type = nullptr;
    GVariant* iv = nullptr;
    GVariant* ciphertext = nullptr;
    g_variant_get(secret.get(), "(&o@ay@ay&s)", &session, &iv, &ciphertext,
                  &content_type);
    const Variant iv_owner(iv);
    const Variant ciphertext_owner(ciphertext);
    size_t iv_size = 0;
    size_t ciphertext_size = 0;
    const auto* iv_data = static_cast<const uint8_t*>(
        g_variant_get_fixed_array(iv, &iv_size, 1));
    const auto* ciphertext_data = static_cast<const uint8_t*>(
        g_variant_get_fixed_array(ciphertext, &ciphertext_size, 1));
    if (session_ != session || !IsAcceptedSecretContentType(content_type) ||
        iv_size != kBlockSize || ciphertext_size == 0 ||
        ciphertext_size > output.bytes.size() ||
        ciphertext_size % kBlockSize != 0) {
      return false;
    }
    size_t clear_size = 0;
    if (!Cipher(false, iv_data, ciphertext_data, ciphertext_size,
                output.bytes.data(), clear_size) ||
        clear_size < context.size() ||
        memcmp(output.bytes.data(), context.data(), context.size()) != 0) {
      return false;
    }
    data_size = clear_size - context.size();
    return true;
  }

  bool Store(const std::string& item,
             const std::string& context,
             const uint8_t* data,
             size_t size) const {
    if (context.size() + size + kBlockSize > kMaxSecretSize) {
      return false;
    }
    SecretBytes<kMaxSecretSize> clear;
    memcpy(clear.bytes.data(), context.data(), context.size());
    memcpy(clear.bytes.data() + context.size(), data, size);
    std::array<uint8_t, kBlockSize> iv{};
    std::array<uint8_t, kMaxSecretSize> ciphertext{};
    size_t ciphertext_size = 0;
    if (!RAND_bytes(iv.data(), iv.size()) ||
        !Cipher(true, iv.data(), clear.bytes.data(), context.size() + size,
                ciphertext.data(), ciphertext_size)) {
      return false;
    }
    CleanseInstallationSecret(clear.bytes.data(), clear.bytes.size());
    GVariant* secret = g_variant_new(
        "(o@ay@ays)", session_.c_str(), ByteArray(iv.data(), iv.size()),
        ByteArray(ciphertext.data(), ciphertext_size), kContentType);
    if (!item.empty()) {
      return static_cast<bool>(Call(item.c_str(), kItemInterface, "SetSecret",
                                    g_variant_new("(@(oayays))", secret), "()"));
    }
    GVariantBuilder properties;
    g_variant_builder_init(&properties, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&properties, "{sv}",
                          "org.freedesktop.Secret.Item.Label",
                          g_variant_new_string("Shorebird update key"));
    g_variant_builder_add(&properties, "{sv}",
                          "org.freedesktop.Secret.Item.Attributes",
                          Attributes(context));
    const auto created = Call(
        collection_.c_str(), kCollectionInterface, "CreateItem",
        g_variant_new("(a{sv}@(oayays)b)", &properties, secret, FALSE), "(oo)");
    if (!created) {
      return false;
    }
    const char* path = nullptr;
    const char* prompt = nullptr;
    g_variant_get(created.get(), "(&o&o)", &path, &prompt);
    return NoPrompt(prompt) && IsItemPath(path);
  }

  bool Delete(const std::string& item) const {
    const auto reply = Call(item.c_str(), kItemInterface, "Delete", nullptr,
                            "(o)");
    if (!reply) {
      return false;
    }
    const char* prompt = nullptr;
    g_variant_get(reply.get(), "(&o)", &prompt);
    return NoPrompt(prompt);
  }

 private:
  Variant BusCall(const char* method, GVariant* input, const char* type) const {
    return Variant(g_dbus_connection_call_sync(
        connection_.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", method, input, G_VARIANT_TYPE(type),
        G_DBUS_CALL_FLAGS_NO_AUTO_START, kCallTimeoutMs, nullptr, nullptr));
  }

  Variant Call(const char* path,
               const char* interface,
               const char* method,
               GVariant* input,
               const char* type) const {
    return Variant(g_dbus_connection_call_sync(
        connection_.get(), owner_.c_str(), path, interface, method, input,
        G_VARIANT_TYPE(type), G_DBUS_CALL_FLAGS_NO_AUTO_START, kCallTimeoutMs,
        nullptr, nullptr));
  }

  std::string ReadAlias(const char* alias) const {
    const auto reply = Call(kServicePath, kServiceInterface, "ReadAlias",
                            g_variant_new("(s)", alias), "(o)");
    if (!reply) {
      return {};
    }
    const char* path = nullptr;
    g_variant_get(reply.get(), "(&o)", &path);
    return path;
  }

  bool IsItemPath(std::string_view path) const {
    return path.size() > collection_.size() + 1 &&
           path.starts_with(collection_) && path[collection_.size()] == '/';
  }

  bool NoPrompt(std::string_view path) const {
    if (path == "/") {
      return true;
    }
    if (path.starts_with("/org/freedesktop/secrets/prompt/")) {
      Call(path.data(), "org.freedesktop.Secret.Prompt", "Dismiss", nullptr,
           "()");
    }
    return false;
  }

  bool OpenEncryptedSession() {
    // Secret Service specifies RFC 2409's second Oakley group for its
    // interoperable encrypted transfer. D-Bus supplies the peer identity.
    constexpr char kPrime[] =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
        "FFFFFFFFFFFFFFFF";
    constexpr int kDhSize = 128;
    BIGNUM* raw_prime = nullptr;
    BN_hex2bn(&raw_prime, kPrime);
    bssl::UniquePtr<BIGNUM> prime(raw_prime);
    bssl::UniquePtr<BIGNUM> order(BN_new());
    bssl::UniquePtr<BIGNUM> generator(BN_new());
    bssl::UniquePtr<DH> dh(DH_new());
    if (!prime || !order || !generator || !dh ||
        !BN_rshift1(order.get(), prime.get()) ||
        !BN_set_word(generator.get(), 2) ||
        !DH_set0_pqg(dh.get(), prime.get(), order.get(), generator.get())) {
      return false;
    }
    prime.release();
    order.release();
    generator.release();
    if (DH_size(dh.get()) != kDhSize || !DH_generate_key(dh.get())) {
      return false;
    }
    std::array<uint8_t, kDhSize> client{};
    const size_t client_size = BN_bn2bin(DH_get0_pub_key(dh.get()), client.data());
    const auto reply = Call(
        kServicePath, kServiceInterface, "OpenSession",
        g_variant_new("(sv)", "dh-ietf1024-sha256-aes128-cbc-pkcs7",
                      ByteArray(client.data(), client_size)),
        "(vo)");
    if (!reply) {
      return false;
    }
    GVariant* public_value = nullptr;
    const char* session = nullptr;
    g_variant_get(reply.get(), "(v&o)", &public_value, &session);
    const Variant public_owner(public_value);
    if (std::string_view(session) == "/") {
      return false;
    }
    session_ = session;
    if (!g_variant_is_of_type(public_value, G_VARIANT_TYPE("ay"))) {
      return false;
    }
    size_t peer_size = 0;
    const auto* public_bytes = static_cast<const uint8_t*>(
        g_variant_get_fixed_array(public_value, &peer_size, 1));
    if (peer_size == 0 || peer_size > kDhSize) {
      return false;
    }
    const bssl::UniquePtr<BIGNUM> peer(
        BN_bin2bn(public_bytes, peer_size, nullptr));
    SecretBytes<kDhSize> shared;
    return peer &&
           DH_compute_key_padded(shared.bytes.data(), peer.get(), dh.get()) ==
               kDhSize &&
           HKDF(transfer_key_.bytes.data(), transfer_key_.bytes.size(),
                EVP_sha256(), shared.bytes.data(), shared.bytes.size(), nullptr,
                0, nullptr, 0);
  }

  bool Cipher(bool encrypt,
              const uint8_t* iv,
              const uint8_t* input,
              size_t input_size,
              uint8_t* output,
              size_t& output_size) const {
    bssl::UniquePtr<EVP_CIPHER_CTX> cipher(EVP_CIPHER_CTX_new());
    int first = 0;
    int final = 0;
    if (!cipher ||
        !EVP_CipherInit_ex(cipher.get(), EVP_aes_128_cbc(), nullptr,
                           transfer_key_.bytes.data(), iv, encrypt) ||
        !EVP_CipherUpdate(cipher.get(), output, &first, input,
                          static_cast<int>(input_size)) ||
        !EVP_CipherFinal_ex(cipher.get(), output + first, &final)) {
      return false;
    }
    output_size = first + final;
    return true;
  }

  Connection connection_;
  std::string owner_;
  std::string collection_;
  std::string session_;
  SecretBytes<kBlockSize> transfer_key_;
};

std::string InstallContext(const std::string& scope, const Marker& marker) {
  return kInstallDomain + scope + ":" +
         Hex(marker.alias.data(), marker.alias.size()) + ":";
}

std::string GrantContext(const std::string& scope,
                         const Marker& marker,
                         const std::string& handle) {
  return kGrantKeyNamespace + scope + ":" +
         Hex(marker.alias.data(), marker.alias.size()) + ":" +
         ScopeHash(std::string_view(
             reinterpret_cast<const char*>(marker.point.data()),
             marker.point.size())) +
         ":" + handle + ":";
}

bool ExportPublicPoint(const EC_KEY* key, InstallationPublicPoint& point) {
  const auto* group = key ? EC_KEY_get0_group(key) : nullptr;
  const auto* public_point = key ? EC_KEY_get0_public_key(key) : nullptr;
  return group && public_point &&
         EC_GROUP_get_curve_name(group) == NID_X9_62_prime256v1 &&
         EC_POINT_point2oct(group, public_point,
                            POINT_CONVERSION_UNCOMPRESSED, point.data(),
                            point.size(), nullptr) == point.size() &&
         ValidateInstallationPoint(point);
}

bssl::UniquePtr<EVP_PKEY> LoadInstallation(const SecretSession& session,
                                           const std::string& scope,
                                           const Marker& marker) {
  const auto context = InstallContext(scope, marker);
  std::string item;
  SecretBytes<kMaxSecretSize> record;
  size_t pkcs8_size = 0;
  if (session.Find(context, item) != ItemState::kPresent ||
      !session.Read(item, context, record, pkcs8_size)) {
    return {};
  }
  CBS input;
  CBS_init(&input, record.bytes.data() + context.size(), pkcs8_size);
  bssl::UniquePtr<EVP_PKEY> key(EVP_parse_private_key(&input));
  CleanseInstallationSecret(record.bytes.data(), record.bytes.size());
  InstallationPublicPoint point{};
  const EC_KEY* ec = key ? EVP_PKEY_get0_EC_KEY(key.get()) : nullptr;
  if (CBS_len(&input) != 0 || !ec || !EC_KEY_get0_private_key(ec) ||
      !ExportPublicPoint(ec, point) || point != marker.point ||
      !EC_KEY_check_key(ec)) {
    return {};
  }
  return key;
}

bool GenerateInstallation(const SecretSession& session,
                          const std::string& scope,
                          Marker& marker) {
  if (!RAND_bytes(marker.alias.data(), marker.alias.size())) {
    return false;
  }
  const auto context = InstallContext(scope, marker);
  std::string existing;
  if (session.Find(context, existing) != ItemState::kMissing) {
    return false;
  }
  bssl::UniquePtr<EC_KEY> ec(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
  bssl::UniquePtr<EVP_PKEY> key(EVP_PKEY_new());
  if (!ec || !key || !EC_KEY_generate_key(ec.get()) ||
      !ExportPublicPoint(ec.get(), marker.point) ||
      !EVP_PKEY_set1_EC_KEY(key.get(), ec.get())) {
    return false;
  }
  SecretBytes<256> pkcs8;
  CBB builder;
  if (!CBB_init_fixed(&builder, pkcs8.bytes.data(), pkcs8.bytes.size())) {
    return false;
  }
  uint8_t* bytes = nullptr;
  size_t size = 0;
  const bool encoded = EVP_marshal_private_key(&builder, key.get()) &&
                       CBB_finish(&builder, &bytes, &size);
  CBB_cleanup(&builder);
  key.reset();
  ec.reset();
  return encoded && session.Store({}, context, bytes, size);
}

class LinuxInstallationKeyStore final : public InstallationKeyStore {
 public:
  explicit LinuxInstallationKeyStore(std::string scope)
      : scope_(std::move(scope)) {}

  bool PublicPoint(bool create_if_missing,
                   InstallationPublicPoint& point) override {
    point.fill(0);
    Marker marker;
    const auto scope = ScopeHash(scope_);
    const auto dir = OpenMarkerDirectory(scope, create_if_missing);
    if (!dir.is_valid()) {
      return false;
    }
    const auto state = ReadMarker(dir.get(), marker);
    if (state == MarkerState::kInvalid ||
        (state == MarkerState::kMissing && !create_if_missing)) {
      return false;
    }
    SecretSession session;
    if (!session.Connect()) {
      return false;
    }
    if (state == MarkerState::kPresent) {
      if (!LoadInstallation(session, scope, marker)) {
        return false;
      }
    } else if (!GenerateInstallation(session, scope, marker) ||
               !LoadInstallation(session, scope, marker) ||
               !CommitMarker(dir.get(), marker)) {
      return false;
    }
    point = marker.point;
    return true;
  }

  bool SignProof(std::string_view message,
                 InstallationSignature& signature) override {
    signature.fill(0);
    const auto scope = ScopeHash(scope_);
    const auto dir = OpenMarkerDirectory(scope, false);
    Marker marker;
    SecretSession session;
    if (!OpenExisting(dir, session, marker)) {
      return false;
    }
    auto key = LoadInstallation(session, scope, marker);
    if (!key) {
      return false;
    }
    std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
    SHA256(reinterpret_cast<const uint8_t*>(message.data()), message.size(),
           digest.data());
    std::array<uint8_t, 72> der{};
    unsigned int der_size = 0;
    const bool signed_proof =
        ECDSA_sign(0, digest.data(), digest.size(), der.data(), &der_size,
                   EVP_PKEY_get0_EC_KEY(key.get()));
    key.reset();
    InstallationSignature normalized{};
    if (!signed_proof || der_size > der.size() ||
        !DecodeInstallationSignature(
            {reinterpret_cast<const char*>(der.data()), der_size},
            normalized)) {
      return false;
    }
    signature = normalized;
    return true;
  }

  bool ReadKey(const std::string& handle, GrantKey& key) override {
    CleanseInstallationSecret(key.data(), key.size());
    if (!ValidHandle(handle)) {
      return false;
    }
    const auto scope = ScopeHash(scope_);
    const auto dir = OpenMarkerDirectory(scope, false);
    Marker marker;
    SecretSession session;
    if (!OpenExisting(dir, session, marker) ||
        !LoadInstallation(session, scope, marker)) {
      return false;
    }
    const auto context = GrantContext(scope, marker, handle);
    std::string item;
    SecretBytes<kMaxSecretSize> record;
    size_t size = 0;
    if (session.Find(context, item) != ItemState::kPresent ||
        !session.Read(item, context, record, size) || size != key.size()) {
      return false;
    }
    std::copy_n(record.bytes.data() + context.size(), key.size(), key.begin());
    return true;
  }

  bool WriteKey(const std::string& handle, const GrantKey& key) override {
    if (!ValidHandle(handle)) {
      return false;
    }
    const auto scope = ScopeHash(scope_);
    const auto dir = OpenMarkerDirectory(scope, false);
    Marker marker;
    SecretSession session;
    if (!OpenExisting(dir, session, marker) ||
        !LoadInstallation(session, scope, marker)) {
      return false;
    }
    const auto context = GrantContext(scope, marker, handle);
    std::string item;
    return session.Find(context, item) != ItemState::kUnavailable &&
           session.Store(item, context, key.data(), key.size());
  }

  bool DeleteKey(const std::string& handle) override {
    if (!ValidHandle(handle)) {
      return false;
    }
    const auto scope = ScopeHash(scope_);
    const auto dir = OpenMarkerDirectory(scope, false);
    Marker marker;
    SecretSession session;
    if (!OpenExisting(dir, session, marker)) {
      return false;
    }
    std::string item;
    switch (session.Find(GrantContext(scope, marker, handle), item)) {
      case ItemState::kPresent:
        return session.Delete(item);
      case ItemState::kMissing:
        return true;
      case ItemState::kUnavailable:
        return false;
    }
  }

 private:
  static bool OpenExisting(const fml::UniqueFD& directory,
                           SecretSession& session,
                           Marker& marker) {
    return directory.is_valid() &&
           ReadMarker(directory.get(), marker) == MarkerState::kPresent &&
           session.Connect();
  }

  const std::string scope_;
};

}  // namespace

std::unique_ptr<InstallationKeyStore> CreatePlatformInstallationKeyStore(
    const std::string& app_storage_path) {
  return app_storage_path.empty()
             ? nullptr
             : std::make_unique<LinuxInstallationKeyStore>(app_storage_path);
}

}  // namespace flutter::shorebird
