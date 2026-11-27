#include "runtime.h"
#include "dependency.h"
#include "globalmem.h"
#include "logical_store_mask.h"
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
#include "source_boundary.h"
#endif
#include "sha256.h"
#ifdef DIFFTEST_S_UC_NATIVE_V1
#include "uc_bridge.h"
#endif
#include <algorithm>
#include <charconv>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sstream>
#include <type_traits>
#include <unistd.h>
#include <utility>

#if defined(CONFIG_DIFFTEST_MEMORYFRAMEEVENT) && defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT)
#error "Memory frame and source-prefix transport cannot be used together"
#endif

namespace rvwmo {
namespace {
CheckResult invalid(const std::string &message) {
  return {CheckStatus::Invalid, 0, message};
}
CheckResult pending(const std::string &message) {
  return {CheckStatus::Pending, 0, message};
}
constexpr size_t cache_line_bytes = 64;
constexpr size_t max_pending_cacheable_stores = 65536;
uint64_t cache_line_address(uint64_t address) {
  return address & ~uint64_t(cache_line_bytes - 1);
}
// A retirement packet can contain up to 256 architectural instructions.
// Reserving this UID interval preserves program order when expanding fusion.
constexpr uint64_t allocation_uid_stride = 256;
enum class ScalarAccess {
  None,
  Read,
  Write
};
ScalarAccess scalar_access(uint32_t instruction) {
  if ((instruction & 3) == 3) {
    if ((instruction & 0x7f) == 0x03)
      return ScalarAccess::Read;
    if ((instruction & 0x7f) == 0x23)
      return ScalarAccess::Write;
  } else if ((instruction & 3) == 0 || (instruction & 3) == 2) {
    const unsigned function = (instruction >> 13) & 7;
    if (function == 2 || function == 3)
      return ScalarAccess::Read;
    if (function == 6 || function == 7)
      return ScalarAccess::Write;
  }
  return ScalarAccess::None;
}
bool scalar_alu(uint32_t instruction) {
  switch (instruction & 0x7f) {
    case 0x13:
    case 0x1b:
    case 0x33:
    case 0x3b:
    case 0x37:
    case 0x17: return true;
    default: return false;
  }
}
// DUT retirement carries expanded instructions, while the reference observer
// reports the original RVC encoding. Only normalize forms with known expansion.
bool fused_arithmetic(uint32_t instruction, uint32_t &expanded) {
  if ((instruction & 3) == 3) {
    if (!scalar_alu(instruction)) return false;
    expanded = instruction;
    return true;
  }
  if (instruction >> 16 || (instruction & 3) != 1) return false;
  const unsigned funct = (instruction >> 13) & 7;
  const unsigned rd = (instruction >> 7) & 31;
  const unsigned imm = ((instruction >> 12) & 1) << 5 | ((instruction >> 2) & 31);
  const int32_t signed_imm = int32_t(imm) - (imm & 32 ? 64 : 0);
  if (funct == 3 && rd != 0 && rd != 2 && imm != 0) { // C.LUI
    expanded = ((uint32_t(signed_imm) & 0xfffff) << 12) | (rd << 7) | 0x37;
    return true;
  }
  if (funct == 1 && rd != 0) { // C.ADDIW (RV64)
    expanded = ((uint32_t(signed_imm) & 0xfff) << 20) | (rd << 15) | (rd << 7) | 0x1b;
    return true;
  }
  return false;
}
bool accepted(const CheckResult &result) {
  return result || result.status == CheckStatus::Pending;
}
std::vector<uint8_t> mask_bytes(uint64_t mask, size_t count) {
  std::vector<uint8_t> bytes(count);
  for (size_t i = 0; i < count; ++i)
    bytes[i] = i < 64 ? (mask >> i) & 1 : 0;
  return bytes;
}
constexpr size_t max_semantic_events = 100000;
// Bound the total raw observer words, including each fused packet's head.
constexpr size_t max_checked_fused_instructions = 100000;
uint64_t enabled_byte_mask(const std::vector<uint8_t> &bytes) {
  uint64_t mask = 0;
  for (size_t byte = 0; byte < bytes.size() && byte < 64; ++byte)
    if (bytes[byte])
      mask |= uint64_t(1) << byte;
  return mask;
}
bool overlap(uint64_t a, const std::vector<uint8_t> &am, uint64_t b, const std::vector<uint8_t> &bm) {
  for (size_t i = 0; i < am.size(); ++i)
    if (am[i] && a + i >= b && a + i - b < bm.size() && bm[a + i - b])
      return true;
  return false;
}
bool is_sha256(const char *value) {
  if (!value || std::strlen(value) != 64)
    return false;
  for (const unsigned char *digit = reinterpret_cast<const unsigned char *>(value); *digit; ++digit)
    if (!std::isxdigit(*digit))
      return false;
  return true;
}
void json_string(std::ostream &output, const char *value) {
  static constexpr char hex[] = "0123456789abcdef";
  output << '"';
  for (const unsigned char *cursor = reinterpret_cast<const unsigned char *>(value); *cursor; ++cursor) {
    const unsigned char character = *cursor;
    if (character == '"' || character == '\\')
      output << '\\' << character;
    else if (character < 0x20)
      output << "\\u00" << hex[character >> 4] << hex[character & 15];
    else
      output << character;
  }
  output << '"';
}
std::string source_producer_name(unsigned hart, unsigned source_id) {
  return std::to_string(hart) + ':' + std::to_string(source_id);
}
#ifdef DIFFTEST_S_UC_NATIVE_V1
std::string external_producer_name(const UcRawProducer &producer) {
  return "uc:" + std::to_string(producer.name_space) + ':' +
      (producer.hart == SFUZZ_UC_GLOBAL_HART ? "global" : std::to_string(producer.hart)) + ':' +
      std::to_string(producer.source_id);
}
void write_external_identity(std::ostream &output, const UcRawProducer &producer) {
  output << "\"namespace\":" << producer.name_space << ",\"owner_hart\":";
  if (producer.hart == SFUZZ_UC_GLOBAL_HART) output << "null";
  else output << producer.hart;
  output << ",\"source_id\":" << producer.source_id << ",\"role\":" << producer.role;
}
#endif
bool create_semantic_sidecar(const char *path, const std::string &json, std::string &artifact_hash) {
  if (!path || *path != '/')
    return false;
  const int descriptor = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (descriptor < 0)
    return false;
  size_t written = 0;
  while (written < json.size()) {
    const ssize_t count = write(descriptor, json.data() + written, json.size() - written);
    if (count < 0 && errno == EINTR)
      continue;
    if (count <= 0)
      break;
    written += static_cast<size_t>(count);
  }
  bool good = written == json.size() && fsync(descriptor) == 0 && lseek(descriptor, 0, SEEK_SET) == 0;
  if (good) {
    Sha256 hash;
    std::array<uint8_t, 4096> bytes{};
    size_t read_bytes = 0;
    while (good) {
      const ssize_t count = read(descriptor, bytes.data(), bytes.size());
      if (count < 0 && errno == EINTR)
        continue;
      if (count < 0) {
        good = false;
        break;
      }
      if (count == 0)
        break;
      read_bytes += static_cast<size_t>(count);
      hash.update(bytes.data(), static_cast<size_t>(count));
    }
    good = good && read_bytes == json.size();
    if (good)
      artifact_hash = hash.finish();
  }
  if (close(descriptor) != 0)
    good = false;
  if (!good)
    unlink(path);
  return good;
}
} // namespace

CheckResult native_uc_profile_from_environment(UcRamProfile &profile) {
  profile = {};
  const char *enabled = std::getenv("DIFFTEST_S_UC_NATIVE");
  if (!enabled || std::strcmp(enabled, "0") == 0)
    return {};
  if (std::strcmp(enabled, "1") != 0)
    return invalid("DIFFTEST_S_UC_NATIVE must be 0 or 1");
#ifdef DIFFTEST_S_UC_NATIVE_V1
  const char *pages = std::getenv("DIFFTEST_S_UC_ZERO_PAGES");
  if (!pages || !*pages)
    return invalid("native UC requires DIFFTEST_S_UC_ZERO_PAGES");
  const std::string text(pages);
  size_t first = 0;
  while (first < text.size()) {
    const size_t comma = text.find(',', first);
    const size_t end = comma == std::string::npos ? text.size() : comma;
    size_t digits = first;
    int base = 10;
    if (end - first >= 2 && text[first] == '0' && (text[first + 1] == 'x' || text[first + 1] == 'X')) {
      digits += 2;
      base = 16;
    }
    uint64_t page = 0;
    const auto parsed = std::from_chars(text.data() + digits, text.data() + end, page, base);
    if (digits == end || parsed.ec != std::errc{} || parsed.ptr != text.data() + end ||
        page < UINT64_C(0x30000000000) || page >= UINT64_C(0x40000000000) || page % 4096 ||
        profile.zero_pages.size() == 64 ||
        std::find(profile.zero_pages.begin(), profile.zero_pages.end(), page) != profile.zero_pages.end())
      return invalid("UC zero pages must be distinct complete aligned extraMem physical addresses");
    profile.zero_pages.push_back(page);
    if (comma == std::string::npos)
      break;
    first = comma + 1;
    if (first == text.size())
      return invalid("UC zero-page list has an empty trailing entry");
  }
  UcBridgeConfig configuration;
  configuration.enabled = configuration.common_clock_verified = true;
  configuration.layout = UcBridgeLayout::PmaLite17;
  configuration.zero_pages = profile.zero_pages;
  for (unsigned hart = 0; hart < 4; ++hart) {
    configuration.producers.push_back({1, hart, 0, SFUZZ_UC_CORE});
    configuration.producers.push_back({1, hart, 16, SFUZZ_UC_MMIO});
  }
  for (unsigned slot = 0; slot < 8; ++slot)
    configuration.producers.push_back({2, SFUZZ_UC_GLOBAL_HART, slot, SFUZZ_UC_AXI});
  configuration.producers.push_back({2, SFUZZ_UC_GLOBAL_HART, 32, SFUZZ_UC_ENDPOINT});
  profile.kind = UcRamProfileKind::LinkNanExtraMemNative;
  profile.native_bridge = std::make_shared<UcBridge>(configuration);
  return profile.native_bridge->snapshot().status;
#else
  return {CheckStatus::Unsupported, 0, "native UC is not compiled into this build"};
#endif
}

Runtime::Runtime(unsigned harts, UcRamProfile uc_profile)
    : harts_(harts), memory_(
          [](uint64_t address) {
            uint8_t byte = 0;
            read_globalmem(address, &byte, 1);
            return byte;
          },
          [this](uint64_t address, uint8_t byte) {
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
            uint8_t previous = 0;
            read_globalmem(address, &previous, 1);
            reference_memory_.remember_write(reference_write_cycle_, address, previous);
#endif
            update_globalmem(address, &byte, 1, 1);
          }),
      checker_(memory_), uc_profile_(std::move(uc_profile)) {
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
  const char *output = std::getenv("DIFFTEST_S_SEMANTIC_OUTPUT");
  const char *observed_prefix = std::getenv("DIFFTEST_S_OBSERVED_PREFIX");
  semantic_export_enabled_ = output && *output && observed_prefix && std::strcmp(observed_prefix, "1") == 0;
#endif
  coverage_ = initialize_uc_profile();
}

CheckResult Runtime::initialize_uc_profile() {
  if (uc_profile_.kind == UcRamProfileKind::Disabled)
    return uc_profile_.zero_pages.empty() && uc_profile_.sources.empty() && !uc_profile_.native_bridge
        ? CheckResult{} : invalid("disabled UC profile carries configuration");
#if NUM_CORES > 1 && defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT)
  const bool native = uc_profile_.kind == UcRamProfileKind::LinkNanExtraMemNative;
  if ((!native && uc_profile_.kind != UcRamProfileKind::LinkNanExtraMemScalar) ||
      (!native && (uc_profile_.sources.size() != harts_.size() || uc_profile_.native_bridge)) ||
      (native && (harts_.size() != 4 || !uc_profile_.sources.empty() || !uc_profile_.native_bridge)) ||
      uc_profile_.zero_pages.empty() ||
      uc_profile_.zero_pages.size() > 64)
    return invalid("UC profile requires a fixed hart roster and at most 64 explicit zero pages");
  std::set<uint64_t> pages;
  for (uint64_t page : uc_profile_.zero_pages) {
    if (page < UINT64_C(0x30000000000) || page >= UINT64_C(0x40000000000) || page % 4096 ||
        !pages.insert(page).second)
      return invalid("UC zero page is duplicated, unaligned or outside independent extraMem");
  }
  for (const auto &sources : uc_profile_.sources) {
    if (sources.request.empty())
      return invalid("UC profile has no request producer");
    for (const auto *role : {&sources.request, &sources.read_sample, &sources.write_effect})
      if (!role->empty() && *role->rbegin() >= UcRamSources::absent)
        return invalid("UC profile has an invalid producer ID");
  }
  // The typed prototype has no independent external-source proof. Native v2
  // records retain the actual Bridge proof and pass its full export checks.
  if (semantic_export_enabled_ && !native)
    semantic_export_overflow_ = true;
  if (native) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
    const auto state = uc_profile_.native_bridge->snapshot();
    if (!state.status)
      return state.status;
    if (state.expected_producers != 17)
      return invalid("native RAM profile requires the pinned passive-raw-v2 producer contract");
    if (!sfuzz_uc_raw_set_consumer_v1([](const SfuzzUcRawRecord *record, void *context) -> int {
          return record && bool(static_cast<UcBridge *>(context)->ingest(*record));
        }, uc_profile_.native_bridge.get()))
      return invalid("native UC consumer registration requires an unused bootstrap-only transport");
    return {}; // GlobalMem is initialized after difftest_init in the simulator.
#else
    return {CheckStatus::Unsupported, 0, "native UC profile requires the native build macro"};
#endif
  }
  return seed_uc_zero_pages();
#else
  return {CheckStatus::Unsupported, 0, "UC profile requires source-prefix transport"};
#endif
}

CheckResult Runtime::seed_uc_zero_pages() {
  if (!global_memory().size())
    return invalid("UC zero-page initialization requires initialized independent GlobalMem");
  for (uint64_t page : uc_profile_.zero_pages)
    for (unsigned byte = 0; byte < 4096; ++byte)
      if (global_memory().contains(page + byte))
        return invalid("UC zero-page registration would overwrite existing reference backing");
  const std::array<uint8_t, 4096> zeros{};
  for (uint64_t page : uc_profile_.zero_pages)
    if (!global_memory().add_region(page, zeros.data(), zeros.size()))
      return invalid("cannot seed independently declared UC zero page");
  uc_memory_initialized_ = true;
  return {};
}

bool Runtime::uc_word_is_declared(uint64_t address) const {
  return address % 8 == 0 && std::find(uc_profile_.zero_pages.begin(), uc_profile_.zero_pages.end(),
      address & ~UINT64_C(4095)) != uc_profile_.zero_pages.end();
}

CheckResult Runtime::submit_uc_request(const UcRequest &request) {
  if (!coverage_)
    return coverage_;
  if (uc_profile_.kind != UcRamProfileKind::LinkNanExtraMemScalar)
    return unsupported("typed UC request requires the legacy qualified profile, not native input");
  if (uc_inputs_.size() == max_semantic_events)
    return failure_ = invalid("UC input queue capacity exhausted");
  finalized_ = false;
  uc_inputs_.emplace_back(request);
  return {};
}

CheckResult Runtime::submit_uc_completion(const UcCompletion &completion) {
  if (!coverage_)
    return coverage_;
  if (uc_profile_.kind != UcRamProfileKind::LinkNanExtraMemScalar)
    return unsupported("typed UC completion requires the legacy qualified profile, not native input");
  if (uc_inputs_.size() == max_semantic_events)
    return failure_ = invalid("UC input queue capacity exhausted");
  finalized_ = false;
  uc_inputs_.emplace_back(completion);
  return {};
}

CheckResult Runtime::validate_uc_source(unsigned hart, const UcSourcePosition &position,
                                       const std::set<unsigned> &allowed) {
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
  if (!allowed.count(position.source_id))
    return {CheckStatus::Unsupported, 0, "UC observation has no qualified profile producer"};
  if (!position.sequence || !position.cycle || position.cycle == UINT64_MAX || position.cycle > latest_cycle_)
    return invalid("UC source position is missing");
  const auto boundary = source_boundary().snapshot();
  if (!boundary.status)
    return boundary.status;
  if (!boundary.catalog_complete || !boundary.reset_epoch_verified)
    return {CheckStatus::Incomplete, 0, "UC source catalog or reset epoch is not verified"};
  const auto producers = source_boundary().producer_watermarks();
  const auto producer = std::find_if(producers.begin(), producers.end(), [&](const auto &source) {
    return source.hart == hart && source.source_id == position.source_id;
  });
  if (producer == producers.end() || producer->kind != 7 || producer->event_sequence < position.sequence)
    return {CheckStatus::Incomplete, 0, "UC source event is not delivered by a registered memory producer"};
  auto &last = uc_source_sequences_[{hart, position.source_id}];
  if (position.sequence <= last || (transport_watermark_ && position.cycle <= *transport_watermark_))
    return invalid("UC source sequence is reused or arrived behind the completed watermark");
  last = position.sequence; // Raw diagnostic phases can leave valid sequence gaps.
  return {};
#else
  (void)hart;
  (void)position;
  (void)allowed;
  return {CheckStatus::Unsupported, 0, "typed UC source requires source-prefix transport"};
#endif
}

CheckResult Runtime::bind_uc_request(const UcRequest &request) {
  if (request.hart >= uc_profile_.sources.size())
    return invalid("UC request names an unregistered legacy hart");
  auto result = validate_uc_source(request.hart, request.source, uc_profile_.sources[request.hart].request);
  return result ? record_uc_request(request) : result;
}

CheckResult Runtime::record_uc_request(const UcRequest &request,
                                      std::shared_ptr<const UcBoundRequest> external_request) {
  if (request.hart >= harts_.size() || !request.transaction_uid || !request.mask ||
      !uc_word_is_declared(request.address) ||
      (request.kind != UcAccessKind::Load && request.kind != UcAccessKind::Store))
    return invalid("UC request has an invalid identity or undeclared RAM span");
  auto &hart = harts_[request.hart];
  const auto allocation = hart.allocations.find(request.robidx);
  if (hart.done || allocation == hart.allocations.end() || !request.allocation_uid ||
      allocation->second.uid != request.allocation_uid)
    return invalid("UC request lacks its live instruction allocation");
  const auto key = std::make_pair(request.hart, request.transaction_uid);
  if (uc_seen_transactions_.count(key) || uc_seen_transactions_.size() == max_semantic_events)
    return invalid("UC transaction identity was reused or capacity exhausted");
  if (request.kind == UcAccessKind::Store) {
    auto bound = bind_store(hart, allocation->second, request.store_uid);
    if (!bound)
      return bound;
    auto &store = hart.stores.at(request.store_uid);
    if (store.cacheable || store.excluded_io || store.uc_requested)
      return invalid("UC request repeats a store or names a non-UC store");
    store.uc_requested = true;
  } else if (request.store_uid) {
    return invalid("UC load request unexpectedly names a store UID");
  }
  uc_seen_transactions_.insert(key);
  uc_transactions_.emplace(key, UcTransaction{request, allocation->second, std::move(external_request)});
  timestamp(request.source.cycle);
  return {};
}

CheckResult Runtime::publish_uc_store(const UcTransaction &transaction, const UcCompletion &completion,
                                      ObservationTime time, std::shared_ptr<const UcJoinedEffect> external_effect) {
  auto &stores = harts_[completion.hart].stores;
  const auto found = stores.find(transaction.request.store_uid);
  if (found == stores.end() || found->second.id != transaction.allocation)
    return invalid("UC publication lost its bound StoreLocal identity");
  auto &store = found->second;
  if (!store.recorded && !store.effect_recorded) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
    if (!external_effect || !external_effect->request.device || completion.mask != 0xff ||
        !uc_word_is_declared(completion.address))
      return pending("UC publication awaits the bound StoreLocal record");
    // Preserve the observed write rank without making DUT bytes locally readable.
    store.memory.po = store.id.uid;
    store.memory.address = completion.address & ~UINT64_C(15);
    const auto offset = completion.address - store.memory.address;
    store.memory.bytes.assign(16, 0);
    std::copy(completion.bytes.begin(), completion.bytes.end(), store.memory.bytes.begin() + offset);
    store.memory.mask = mask_bytes(uint64_t(completion.mask) << offset, 16);
    auto result = checker_.memory_writer(store.id, store.memory.writer);
    if (!result) return result;
    store.operation.id = store.id;
    store.operation.store = true;
    store.operation.address = store.memory.address;
    store.operation.byte_mask = store.memory.mask;
    result = checker_.record_store(store.memory, store.operation, StoreVerification::AwaitingReference);
    if (!accepted(result)) return result;
    store.effect_recorded = true;
#else
    return pending("UC publication awaits the bound StoreLocal record");
#endif
  }
  const auto mask = mask_bytes(completion.mask, 8);
  for (size_t byte = 0; byte < store.memory.mask.size(); ++byte) {
    const uint64_t address = store.memory.address + byte;
    const bool enabled = address >= completion.address && address - completion.address < 8 &&
                         mask[address - completion.address];
    if (bool(store.memory.mask[byte]) != enabled ||
        (enabled && store.memory.bytes[byte] != completion.bytes[address - completion.address]))
      return {CheckStatus::Violation, 0, "UC publication differs from its bound StoreLocal bytes/mask"};
  }
  for (unsigned byte = 0; byte < 8; ++byte)
    if (mask[byte] && (completion.address + byte < store.memory.address ||
        completion.address + byte - store.memory.address >= store.memory.mask.size()))
      return {CheckStatus::Violation, 0, "UC publication enables bytes outside its StoreLocal record"};
  auto result = checker_.observe_global(completion.address,
      {completion.bytes.begin(), completion.bytes.end()}, mask,
      std::vector<MemoryWriter>(8, store.memory.writer), {store.memory.writer}, time);
  if (accepted(result)) {
    store.qualified_uc = true;
    store.external_effect = external_effect;
  }
  if (result && semantic_export_enabled_ && external_effect && !semantic_export_overflow_) {
    if (semantic_loads_.size() + semantic_groups_.size() == max_semantic_events) {
      semantic_export_overflow_ = true;
    } else {
      SemanticGroup record{completion.hart, completion.transaction_uid, completion.source.cycle,
          UcRamSources::absent, 0, completion.address, completion.mask, {store.id},
          {{store.id, enabled_byte_mask(store.memory.mask)}}, std::move(external_effect)};
      semantic_groups_.push_back(std::move(record));
    }
  }
  return result;
}

CheckResult Runtime::validate_native_uc_store(const Active &active) const {
#ifdef DIFFTEST_S_UC_NATIVE_V1
  if (!active.uc_store_effect)
    return {};
  const auto &effect = *active.uc_store_effect;
  const auto proof = uc_profile_.native_bridge->validate_qualified_effect(effect.request.key, effect.proof.endpoint_effect);
  if (!proof) return proof;
  if (!effect.request.device || !effect.request.write || !uc_word_is_declared(effect.request.address) ||
      effect.request.mask != 0xff || effect.request.store_uid != active.store_uid ||
      effect.request.allocation.uid != active.instruction.uid ||
      effect.sample_cycle > active.retirement_source_cycle)
    return invalid("device-classified RAM store lacks its prior qualified effect");
#else
  (void)active;
#endif
  return {};
}

CheckResult Runtime::capture_uc_completion(const UcCompletion &completion) {
  if (completion.hart >= uc_profile_.sources.size())
    return invalid("UC completion names an unregistered legacy hart");
  const auto &sources = uc_profile_.sources[completion.hart];
  auto result = validate_uc_source(completion.hart, completion.source,
      completion.observation == UcObservationKind::WriteEffect ? sources.write_effect : sources.read_sample);
  return result ? enqueue_uc_completion(completion) : result;
}

CheckResult Runtime::enqueue_uc_completion(const UcCompletion &completion,
                                          std::shared_ptr<const UcJoinedEffect> external_effect) {
  const auto binding = uc_transactions_.find({completion.hart, completion.transaction_uid});
  if (binding == uc_transactions_.end())
    return invalid("UC completion has no unique request binding");
  const auto transaction = binding->second;
  if (bool(transaction.external_request) != bool(external_effect))
    return invalid("legacy and native UC transaction proofs cannot be mixed");
  const auto &request = transaction.request;
  if (completion.observation == UcObservationKind::UnqualifiedGrant)
    return {CheckStatus::Unsupported, 0, "raw UC grant has no read-sample or write-effect qualification"};
  const bool store = request.kind == UcAccessKind::Store;
  if (completion.observation != (store ? UcObservationKind::WriteEffect : UcObservationKind::ReadSample) ||
      completion.denied || completion.corrupt)
    return {CheckStatus::Unsupported, 0, "UC completion kind or error is outside scalar RAM coverage"};
  if (completion.address != request.address || completion.mask != request.mask ||
      completion.source.cycle < request.source.cycle)
    return invalid("UC completion address, mask or time differs from its bound request");
  if (transport_watermark_ && completion.source.cycle <= *transport_watermark_)
    return invalid("UC physical effect arrived behind the effective memory watermark");
  CheckResult result;
  timestamp(completion.source.cycle);
  auto &hart = harts_[completion.hart];
  if (store) {
    observe_write(completion.source.cycle, completion.hart, completion.address, mask_bytes(completion.mask, 8), true);
    result = events_.emplace(EventKey{completion.source.cycle, 4, completion.transaction_uid, completion.hart},
        [this, transaction, completion, external_effect](ObservationTime time) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
          if (external_effect) {
            const auto proof = uc_profile_.native_bridge->validate_memory_effect(
                external_effect->request.key, external_effect->proof.endpoint_effect);
            if (!proof) return proof;
          }
#endif
          return publish_uc_store(transaction, completion, time, external_effect);
        }).second ? CheckResult{} : invalid("duplicate UC publication ordering key");
  } else {
    const auto live = hart.allocations.find(request.robidx);
    if (live == hart.allocations.end() || live->second != transaction.allocation || hart.done)
      return invalid("UC read completion refers to a stale allocation generation");
    if (hart.loads.count(transaction.allocation))
      return invalid("UC read duplicates an existing final-attempt load sample");
    auto load = std::make_shared<Load>();
    load->operation.id = transaction.allocation;
    load->operation.attempt = hart.attempts[transaction.allocation]++;
    load->operation.address = completion.address & ~UINT64_C(15);
    const size_t offset = completion.address - load->operation.address;
    load->operation.byte_mask = mask_bytes(uint64_t(completion.mask) << offset, 16);
    load->operation.load = true;
    load->operation.source_kind = ReadSourceKind::ModeledWitness;
    load->actual.resize(16);
    std::copy(completion.bytes.begin(), completion.bytes.end(), load->actual.begin() + offset);
    load->source_id = completion.source.source_id;
    load->source_sequence = completion.source.sequence;
    load->source_cycle = completion.source.cycle;
    load->qualified_uc = true;
    load->external_effect = std::move(external_effect);
    hart.loads[transaction.allocation] = load;
    loads_by_cycle_[completion.source.cycle].push_back(load);
    result = events_.emplace(EventKey{completion.source.cycle, 1, transaction.allocation.uid, completion.hart},
        [this, load](ObservationTime time) { return observe(load, time); }).second
        ? CheckResult{} : invalid("duplicate UC read ordering key");
  }
  if (result)
    uc_transactions_.erase(binding);
  return result;
}

CheckResult Runtime::consume_native_uc_request(const UcBoundRequest &bound) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
  auto result = uc_profile_.native_bridge->validate_position(bound.source);
  if (!result) return result;
  if (bound.source.producer.name_space != SFUZZ_UC_CORE_HART_EXTERNAL ||
      bound.source.producer.role != SFUZZ_UC_CORE || bound.source.producer.hart != bound.key.hart ||
      bound.key.epoch != bound.source.epoch)
    return invalid("native request has a relabeled external source");
  UcRequest request;
  request.hart = bound.key.hart;
  request.transaction_uid = bound.key.transaction_uid;
  request.robidx = bound.robidx;
  request.allocation_uid = bound.allocation.uid;
  request.kind = bound.write ? UcAccessKind::Store : UcAccessKind::Load;
  request.store_uid = bound.store_uid;
  request.address = bound.address;
  request.mask = bound.mask;
  request.source.cycle = bound.source.cycle; // No legacy source ID is fabricated.
  if (bound.allocation.hart != request.hart || bound.allocation.epoch || bound.allocation.subaccess)
    return invalid("native request does not identify the scalar Runtime allocation");
  result = record_uc_request(request, std::make_shared<UcBoundRequest>(bound));
  if (result) ++native_bound_requests_;
  return result;
#else
  (void)bound;
  return {CheckStatus::Unsupported, 0, "native UC is not compiled"};
#endif
}

CheckResult Runtime::consume_native_uc_effect(const UcJoinedEffect &effect) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
  const auto &position = effect.proof.endpoint_effect;
  auto result = uc_profile_.native_bridge->validate_memory_effect(effect.request.key, position);
  if (!result) return result;
  const auto binding = uc_transactions_.find({effect.request.key.hart, effect.request.key.transaction_uid});
  if (binding == uc_transactions_.end() || !binding->second.external_request ||
      binding->second.allocation != effect.request.allocation ||
      !(binding->second.external_request->source == effect.request.source) ||
      position.producer.name_space != SFUZZ_UC_GLOBAL_EXTERNAL ||
      position.producer.hart != SFUZZ_UC_GLOBAL_HART || position.producer.role != SFUZZ_UC_ENDPOINT ||
      effect.sample_cycle != position.cycle || effect.sample_edge != position.edge)
    return invalid("native effect does not retain its joined allocation and global source position");
  UcCompletion completion;
  completion.hart = effect.request.key.hart;
  completion.transaction_uid = effect.request.key.transaction_uid;
  completion.observation = effect.request.write ? UcObservationKind::WriteEffect : UcObservationKind::ReadSample;
  completion.address = effect.request.address;
  completion.mask = effect.request.mask;
  completion.bytes = effect.bytes;
  completion.source.cycle = effect.sample_cycle;
  result = enqueue_uc_completion(completion, std::make_shared<UcJoinedEffect>(effect));
  if (result) ++native_queued_effects_;
  return result;
#else
  (void)effect;
  return {CheckStatus::Unsupported, 0, "native UC is not compiled"};
#endif
}

CheckResult Runtime::capture_native_uc(const std::vector<DiffTestState *> &states) {
  if (uc_profile_.kind != UcRamProfileKind::LinkNanExtraMemNative)
    return {};
#if defined(DIFFTEST_S_UC_NATIVE_V1) && defined(CONFIG_DIFFTEST_MEMORYTIMEEVENT)
  auto &bridge = *uc_profile_.native_bridge;
  if (sfuzz_uc_raw_poisoned_v1() || !sfuzz_uc_raw_drain_v1()) {
    const auto state = bridge.snapshot();
    return state.status ? invalid("native UC raw transport is poisoned or failed to drain") : state.status;
  }
  std::vector<uint64_t> frames;
  for (const auto *state : states) frames.push_back(state->memory_time.timestamp);
  auto result = bridge.bind_frame(frames,
      [this](unsigned hart, uint16_t rob, uint64_t store_uid, bool write, OperationId &allocation) -> CheckResult {
        if (hart >= harts_.size() || harts_[hart].done)
          return invalid("native request names an inactive hart");
        const auto live = harts_[hart].allocations.find(rob);
        if (live == harts_[hart].allocations.end())
          return invalid("native request has no same-frame live allocation");
        allocation = live->second;
        if (write) {
          const auto store = harts_[hart].stores.find(store_uid);
          if (!store_uid || (store != harts_[hart].stores.end() && store->second.id != allocation))
            return invalid("native request store UID differs from its live allocation");
        } else if (store_uid) {
          return invalid("native read request carries a store UID");
        }
        return {};
      });
  if (!result) return result;
  result = bridge.drain_requests([this](const UcBoundRequest &request) { return consume_native_uc_request(request); });
  if (!result) return result;
  // These sinks return Pass only after an actual Runtime obligation or effect
  // has been recorded; Bridge may then release its semantic watermark hold.
  result = bridge.drain_effects([this](const UcJoinedEffect &effect) { return consume_native_uc_effect(effect); });
  if (!native_uc_startup_logged_) {
    print_native_uc_diagnostics("first_capture");
    native_uc_startup_logged_ = true;
  }
  return result;
#else
  (void)states;
  return {CheckStatus::Unsupported, 0, "native UC is not compiled"};
#endif
}

std::optional<uint64_t> Runtime::uc_effective_watermark(std::optional<uint64_t> legacy) const {
#ifdef DIFFTEST_S_UC_NATIVE_V1
  if (uc_profile_.kind == UcRamProfileKind::LinkNanExtraMemNative)
    return uc_profile_.native_bridge->effective_watermark(legacy);
#endif
  return legacy;
}

void Runtime::print_native_uc_diagnostics(const char *phase) const {
#if defined(DIFFTEST_S_UC_NATIVE_V1) && defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT)
  if (uc_profile_.kind != UcRamProfileKind::LinkNanExtraMemNative || !uc_profile_.native_bridge)
    return;
  const auto state = uc_profile_.native_bridge->snapshot();
  const auto producers = uc_profile_.native_bridge->producer_watermarks();
  const auto verified = std::count_if(producers.begin(), producers.end(), [](const auto &producer) {
    return producer.reset_verified;
  });
  const auto effective = uc_effective_watermark(source_boundary().snapshot().closed_through);
  std::ostringstream output;
  output << "UC_NATIVE_STATE_V1 {\"phase\":";
  json_string(output, phase);
  output << ",\"external_producers\":" << producers.size() << ",\"reset_verified\":" << verified
         << ",\"bound_requests\":" << native_bound_requests_ << ",\"queued_effects\":" << native_queued_effects_
         << ",\"pending_records\":" << state.pending_records << ",\"pending_transactions\":" << state.pending_transactions
         << ",\"pending_prefixes\":" << state.pending_prefixes
         << ",\"unacknowledged_requests\":" << state.unacknowledged_requests
         << ",\"unacknowledged_effects\":" << state.unacknowledged_effects;
  const auto watermark = [&](const char *name, std::optional<uint64_t> cycle) {
    output << ",\"" << name << "\":";
    if (cycle) output << *cycle;
    else output << "null";
  };
  watermark("raw_closed", state.raw_closed_through);
  watermark("joined_closed", state.fully_joined_closed_through);
  watermark("effective_closed", effective);
  output << '}';
  std::puts(output.str().c_str());
  std::fflush(stdout);
#else
  (void)phase;
#endif
}

CheckResult Runtime::capture_uc_inputs() {
  while (!uc_inputs_.empty()) {
    const auto result = std::visit([this](const auto &event) -> CheckResult {
      if constexpr (std::is_same_v<std::decay_t<decltype(event)>, UcRequest>)
        return bind_uc_request(event);
      else
        return capture_uc_completion(event);
    }, uc_inputs_.front());
    if (!result)
      return failure_ = result;
    uc_inputs_.pop_front();
  }
  return {};
}

bool Runtime::independently_execute_skipped_uc(unsigned hart) const {
  return coverage_ && failure_ && hart < harts_.size() && harts_[hart].active && harts_[hart].active->qualified_uc;
}

bool Runtime::read_reference_memory(unsigned hart, uint64_t address, size_t size, uint8_t *bytes) const {
  if (hart >= harts_.size() || !bytes || !global_memory().contains(address, size))
    return false;
  const auto &h = harts_[hart];
  const uint64_t before_po = h.active ? h.active->instruction.uid
                                     : h.last_retired_uid + (h.last_retired_uid != UINT64_MAX);
  for (size_t byte = 0; byte < size; ++byte) {
    const uint64_t at = address + byte;
    std::optional<uint64_t> after_po;
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
    const auto *published = reference_memory_.preceding_store(hart, before_po, at);
    if (published)
      after_po = published->store.po;
#endif
    if (memory_.read_local(hart, before_po, at, bytes[byte], after_po))
      continue;
    if (memory_.has_pending_local(hart, before_po, at, after_po))
      return false;
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
    if (published) {
      const auto store = h.stores.find(published->store_uid);
      if (store != h.stores.end() && !store->second.ref_verified)
        return false;
      bytes[byte] = published->store.bytes[at - published->store.address];
      continue;
    }
#endif
    if (!read_reference_global(at, 1, bytes + byte))
      return false;
  }
  return true;
}

bool Runtime::read_reference_global(uint64_t address, size_t size, uint8_t *bytes) const {
  if (!global_memory().read(address, bytes, size))
    return false;
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  for (size_t byte = 0; byte < size; ++byte)
    if (const auto previous = reference_memory_.previous_byte(address + byte))
      bytes[byte] = *previous;
#endif
  return true;
}

CheckResult Runtime::unsupported(const std::string &reason) {
  if (coverage_)
    coverage_ = {CheckStatus::Unsupported, 0, reason};
  return coverage_;
}
CheckResult Runtime::bind_store(Hart &hart, const OperationId &id, uint64_t uid) {
  if (!uid)
    return invalid("store observation has no UID");
  const auto by_uid = hart.stores.find(uid);
  const auto by_instruction = hart.instruction_stores.find(id);
  if (by_uid != hart.stores.end() || by_instruction != hart.instruction_stores.end()) {
    if (by_uid == hart.stores.end() || by_instruction == hart.instruction_stores.end() ||
        by_uid->second.id != id || by_instruction->second != uid)
      return invalid("store UID and ROB allocation do not identify the same store");
    return {};
  }
  Store store;
  store.id = id;
  hart.stores.emplace(uid, std::move(store));
  hart.instruction_stores.emplace(id, uid);
  store_uids_.emplace(id, uid);
  return {};
}
CheckResult Runtime::timestamp_memory_event(uint64_t cycle) {
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  if (!frame_cycle_ || cycle != *frame_cycle_)
    return invalid("memory event timestamp " + std::to_string(cycle) + " does not match simulation frame " +
                   (frame_cycle_ ? std::to_string(*frame_cycle_) : "missing"));
#endif
  timestamp(cycle);
  return {};
}

void Runtime::timestamp(uint64_t cycle) {
  latest_cycle_ = std::max(latest_cycle_, cycle);
  last_effect_cycle_ = std::max(last_effect_cycle_, cycle);
  touched_cycles_.insert(cycle);
}
CheckResult Runtime::allocate(unsigned hart, uint16_t rob) {
  auto &h = harts_.at(hart);
  auto old = h.allocations.find(rob);
  if (old != h.allocations.end()) {
    // A reused ROB slot ends the previous allocation's speculative lifetime.
    // Committed stores remain live until their normal global/PPO reclamation.
    h.unsupported_allocations.erase(old->second);
    auto identity = h.instruction_stores.find(old->second);
    if (identity != h.instruction_stores.end()) {
      auto store = h.stores.find(identity->second);
      if (!store->second.recorded) {
        if (store->second.effect_recorded)
          return invalid("physically published RAM store allocation reused before StoreLocal");
        h.stores.erase(store);
        store_uids_.erase(old->second);
        h.instruction_stores.erase(identity);
      }
    }
    auto sample = h.loads.find(old->second);
    if (sample != h.loads.end() && !sample->second->retired) {
      sample->second->cancelled = true;
      if (sample->second->observed) {
        auto result = checker_.cancel_load(sample->second->operation.id, sample->second->operation.attempt);
        if (!accepted(result))
          return result;
      }
      h.attempts.erase(old->second);
      h.loads.erase(sample);
    }
  }
  if (h.next_uid > std::numeric_limits<uint64_t>::max() - allocation_uid_stride)
    return invalid("instruction observation UID exhausted");
  h.allocations[rob] = {hart, 0, h.next_uid, 0};
  h.next_uid += allocation_uid_stride;
  return {};
}

CheckResult Runtime::observe(const std::shared_ptr<Load> &load, ObservationTime time) {
  if (load->cancelled)
    return {};
#ifdef DIFFTEST_S_UC_NATIVE_V1
  if (load->external_effect) {
    const auto &effect = *load->external_effect;
    const auto proof = uc_profile_.native_bridge->validate_memory_effect(effect.request.key,
                                                                       effect.proof.endpoint_effect);
    if (!proof) return proof;
  }
#endif
  load->operation.read_time = time;
  // Physical tags remain diagnostics. The read-value witness is derived from
  // the fixed-order LocalMem/GlobalMem model, including late local stores.
  auto result = checker_.observe_load(load->operation, load->operation.id.uid, {});
  if (accepted(result)) {
    load->observed = true;
    return {};
  }
  return result;
}
CheckResult Runtime::complete_group(const Group &group, ObservationTime time) {
  auto &h = harts_.at(group.hart);
  auto line = h.cacheable_stores.find(group.address);
  if (line == h.cacheable_stores.end() || line->second.size() < group.member_count)
    return {CheckStatus::Incomplete, 0, "Sbuffer completion lacks its StoreLocal prefix"};
  auto &pending_stores = line->second;
  if (pending_stores[group.member_count - 1] != group.last_store_uid)
    return invalid("Sbuffer completion tail UID differs from its StoreLocal prefix");
  if (group.member_count > std::numeric_limits<uint64_t>::max() - time.rank)
    return invalid("merged writer rank space exhausted");

  // Replay the full program-order prefix, including overwritten stores.
  std::array<uint64_t, cache_line_bytes> final_uids{};
  std::vector<MemoryWriter> writers(cache_line_bytes);
  std::vector<uint8_t> architectural_mask(cache_line_bytes);
  std::vector<MemoryWriter> completed;
  std::vector<ObservationTime> completion_times;
  completed.reserve(group.member_count);
  completion_times.reserve(group.member_count);
  for (size_t index = 0; index < group.member_count; ++index) {
    const auto uid = pending_stores[index];
    const auto &store = h.stores.at(uid);
    if (store.local_cycle > group.cycle)
      return invalid("Sbuffer completion precedes a StoreLocal in its prefix");
    completed.push_back(store.memory.writer);
    completion_times.push_back({time.rank + completion_times.size(), true});
    const auto offset = store.memory.address - group.address;
    for (size_t byte = 0; byte < store.memory.mask.size(); ++byte)
      if (store.memory.mask[byte]) {
        const auto lane = offset + byte;
        final_uids[lane] = uid;
        writers[lane] = store.memory.writer;
        architectural_mask[lane] = 1;
      }
  }
  // Refill-only bytes can widen the physical mask, but must have no writer.
  for (size_t byte = 0; byte < cache_line_bytes; ++byte)
    if ((final_uids[byte] && !group.mask[byte]) ||
        (group.mask[byte] && group.writers[byte] != final_uids[byte]))
      return invalid("Sbuffer byte writer or mask differs from its StoreLocal prefix: hart=" +
                     std::to_string(group.hart) + " group=" + std::to_string(group.id) +
                     " byte=" + std::to_string(byte));

  auto result =
      checker_.observe_global(group.address, group.bytes, architectural_mask, writers, completed, completion_times);
  if (!accepted(result))
    return result;
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  for (size_t index = 0; index < group.member_count; ++index) {
    const auto uid = pending_stores[index];
    reference_memory_.remember_store(group.cycle, uid, h.stores.at(uid).memory);
  }
#endif
  if (semantic_export_enabled_) {
    if (semantic_loads_.size() + semantic_groups_.size() == max_semantic_events) {
      semantic_export_overflow_ = true;
    } else if (!semantic_export_overflow_) {
      SemanticGroup record{group.hart, group.id, group.cycle, group.source_id, group.source_sequence,
                           group.address, enabled_byte_mask(architectural_mask), {}};
      for (size_t index = 0; index < group.member_count; ++index) {
        const auto &member = h.stores.at(pending_stores[index]).id;
        record.members.push_back(member);
        record.visible_member_masks.emplace(member, 0);
      }
      for (size_t byte = 0; byte < cache_line_bytes; ++byte)
        if (final_uids[byte])
          record.visible_member_masks.at(h.stores.at(final_uids[byte]).id) |= UINT64_C(1) << byte;
      semantic_groups_.push_back(std::move(record));
    }
  }
  pending_stores.erase(pending_stores.begin(), pending_stores.begin() + group.member_count);
  h.pending_cacheable_stores -= group.member_count;
  if (pending_stores.empty())
    h.cacheable_stores.erase(line);
  ranks_consumed_ = completed.size();
  return {};
}
void Runtime::observe_write(uint64_t cycle, unsigned hart, uint64_t address, const std::vector<uint8_t> &mask,
                            bool qualified_uc) {
  auto &writes = writes_by_cycle_[cycle];
  for (const auto &other : writes)
    if (overlap(address, mask, other.address, other.mask)) {
      if (qualified_uc || other.qualified_uc)
        unsupported("INCOMPLETE_ORDER: overlapping same-cycle UC writes lack arbitration order");
      else if (other.hart != hart)
        unsupported("INCOMPLETE_ORDER: simultaneous cross-hart writes lack arbitration order");
    }
  writes.push_back({hart, address, mask, qualified_uc});
}

CheckResult Runtime::observe_atomic(unsigned hart, const std::shared_ptr<Atomic> &atomic, ObservationTime time) {
  const bool sc = atomic->kind == AtomicKind::StoreConditional;
  const bool lr = atomic->kind == AtomicKind::LoadReserved;
  if (!sc && !atomic->read_seen)
    return pending("atomic read observation has not arrived");
  if (!lr)
    for (unsigned byte = 0; byte < 8; ++byte)
      if (((atomic->mask >> byte) & 1) &&
          memory_.has_pending_local(hart, atomic->id.uid, atomic->address + byte))
        return {CheckStatus::Violation, 1, "atomic write precedes an older same-address pending store"};
  MemoryOperation operation;
  operation.id = atomic->id;
  operation.attempt = atomic->attempt;
  operation.address = atomic->address;
  operation.byte_mask = mask_bytes(atomic->mask, 8);
  operation.load = !sc;
  operation.store = !lr;
  operation.atomic = !lr && !sc;
  operation.lr = lr;
  operation.sc = sc;
  if (!sc)
    operation.read_time = time;
  if (!lr)
    operation.write_time = time;
  operation.source_kind = ReadSourceKind::ModeledWitness;
  if (!sc) {
    auto load = std::make_shared<Load>();
    load->operation = operation;
    for (unsigned byte = 0; byte < 8; ++byte)
      load->actual.push_back(atomic->old_data >> (8 * byte));
    auto result = checker_.observe_load(operation, atomic->id.uid, {});
    if (!result)
      return result;
    load->observed = true;
    atomic->load = load;
    harts_[hart].loads[atomic->id] = load;
  }
  if (!lr) {
    // Snapshot an RMW before registering its writer. SC has no read effect.
    atomic->store.po = atomic->id.uid;
    atomic->store.address = atomic->address;
    atomic->store.mask = operation.byte_mask;
    for (unsigned byte = 0; byte < 8; ++byte)
      atomic->store.bytes.push_back(atomic->new_data >> (8 * byte));
    auto result = checker_.memory_writer(atomic->id, atomic->store.writer);
    if (!result)
      return result;
    result = checker_.record_store(atomic->store, operation, StoreVerification::Provisional);
    if (!result)
      return result;
    result = checker_.observe_global(atomic->address, atomic->store.bytes, atomic->store.mask,
                                     std::vector<MemoryWriter>(8, atomic->store.writer), {atomic->store.writer}, time);
    if (!result)
      return result;
  }
  if (semantic_export_enabled_) {
    // This callback occurs only for a sampled LR or an observed RMW/SC write.
    // The SC success response can arrive later, but finish() must verify it.
    // A successful RMW is one audited operation, but its read and write may
    // sample distinct original source cycles. Preserve both for overlap checks.
    const bool separate_read_cycle = atomic->kind == AtomicKind::Rmw &&
                                     atomic->read_source_cycle != atomic->source_cycle;
    const size_t source_points = separate_read_cycle ? 2 : 1;
    if (excluded_atomic_effect_count_ == std::numeric_limits<uint64_t>::max() ||
        semantic_atomic_effects_.size() > max_semantic_events - source_points) {
      semantic_export_overflow_ = true;
    } else {
      ++excluded_atomic_effect_count_;
      semantic_atomic_effects_.push_back({hart, atomic->source_cycle, atomic->address, atomic->mask});
      if (separate_read_cycle)
        semantic_atomic_effects_.push_back({hart, atomic->read_source_cycle, atomic->address, atomic->mask});
    }
  }
  atomic->observed = true;
  return {};
}

CheckResult Runtime::capture_atomics(unsigned hart, DiffTestState &state) {
#ifdef CONFIG_DIFFTEST_ATOMICMEMORYEVENT
  auto &h = harts_[hart];
  std::vector<DifftestAtomicMemoryEvent> events;
  for (auto &event : state.atomic_memory)
    if (event.valid) {
      events.push_back(event);
      event.valid = 0;
    }
  std::sort(events.begin(), events.end(), [](const auto &left, const auto &right) {
    const auto priority = [](unsigned phase) { return phase == 3 ? 0 : phase == 4 ? 1 : phase + 2; };
    return std::make_pair(left.timestamp, priority(left.phase)) <
           std::make_pair(right.timestamp, priority(right.phase));
  });
  for (const auto &event : events) {
    auto stamped = timestamp_memory_event(event.timestamp);
    if (!stamped)
      return stamped;
    if (event.phase == 3) {
      if (h.atomic_inflight)
        return invalid("overlapping atomic lifecycles on one hart");
      auto allocation = h.allocations.find(event.robidx);
      if (!event.identityValid || allocation == h.allocations.end())
        return invalid("atomic begin lacks ROB generation");
      auto atomic = std::make_shared<Atomic>();
      atomic->id = allocation->second;
      if (event.fuop == 2 || event.fuop == 3)
        atomic->kind = AtomicKind::LoadReserved;
      if (event.fuop == 6 || event.fuop == 7)
        atomic->kind = AtomicKind::StoreConditional;
      h.atomics[atomic->id] = atomic;
      h.atomic_inflight = atomic;
      continue;
    }
    auto atomic = h.atomic_inflight;
    if (!atomic)
      return invalid("atomic effect lacks an active lifecycle");
    if (event.identityValid) {
      auto allocation = h.allocations.find(event.robidx);
      if (allocation == h.allocations.end() || !(allocation->second == atomic->id))
        return invalid("atomic lifecycle ROB identity changed");
    }
    if (event.error)
      return unsupported("atomic observation reported an access error");
    if (event.phase == 4) {
      if ((!atomic->request_seen && event.attempt != 0) ||
          (atomic->request_seen && (!atomic->awaiting_retry || event.attempt != atomic->attempt + 1)))
        return invalid("atomic request attempt is duplicated or skips its replay lifecycle");
      if ((event.mask != 0x0f && event.mask != 0xf0 && event.mask != 0xff) ||
          !global_memory().contains(event.addr & ~UINT64_C(7), 8))
        return unsupported("atomic operand range or width is not supported");
      atomic->address = event.addr & ~UINT64_C(7);
      atomic->mask = event.mask;
      atomic->attempt = event.attempt;
      atomic->request_seen = true;
      atomic->awaiting_retry = false;
    } else if (event.phase == 5) {
      if (!atomic->request_seen || atomic->awaiting_retry || atomic->read_seen || atomic->write_seen || atomic->response_seen)
        return invalid("atomic replay does not follow an outstanding request without accepted effects");
      atomic->read_seen = false;
      atomic->awaiting_retry = true;
    } else if (event.phase == 1) {
      if (!atomic->request_seen || atomic->awaiting_retry || atomic->read_seen || atomic->write_seen)
        return invalid("atomic read effect is duplicated or lacks an outstanding request");
      if (atomic->kind == AtomicKind::StoreConditional || atomic->address != event.addr || atomic->mask != event.mask)
        return invalid("atomic read operand differs from its request");
      atomic->old_data = event.data;
      atomic->read_source_cycle = event.timestamp;
      atomic->read_seen = true;
      if (atomic->kind == AtomicKind::LoadReserved) {
        if (transport_watermark_ && event.timestamp <= *transport_watermark_)
          return invalid("LR sample arrived behind the completed watermark");
        atomic->source_cycle = event.timestamp;
        reserved_reads_by_cycle_[event.timestamp].push_back(atomic);
        const auto key = EventKey{event.timestamp, 1, atomic->id.uid, hart};
        auto inserted = events_.emplace(key, [this, hart, atomic](ObservationTime time) {
          return observe_atomic(hart, atomic, time);
        });
        if (!inserted.second)
          return invalid("duplicate LR read observation key");
      }
    } else if (event.phase == 2) {
      if (!atomic->request_seen || atomic->awaiting_retry || atomic->kind == AtomicKind::LoadReserved || atomic->write_seen ||
          (atomic->kind == AtomicKind::Rmw && !atomic->read_seen) ||
          atomic->address != event.addr || atomic->mask != event.mask)
        return invalid("atomic write does not match its request/read effect");
      if ((event.mask != 0x0f && event.mask != 0xf0 && event.mask != 0xff) || (event.addr & 7) ||
          !global_memory().contains(event.addr, 8))
        return unsupported("atomic write range or width is not supported");
      if (transport_watermark_ && event.timestamp <= *transport_watermark_)
        return invalid("atomic write arrived behind completed transport watermark");
      atomic->source_cycle = event.timestamp;
      atomic->new_data = event.data;
      atomic->write_seen = true;
      observe_write(event.timestamp, hart, event.addr, mask_bytes(event.mask, 8));
      auto inserted = events_.emplace(EventKey{event.timestamp, 3, atomic->id.uid, hart},
                                      [this, hart, atomic](ObservationTime time) {
                                        return observe_atomic(hart, atomic, time);
                                      });
      if (!inserted.second)
        return invalid("duplicate atomic write observation key");
    } else if (event.phase == 6) {
      if (!atomic->request_seen || atomic->awaiting_retry || atomic->response_seen)
        return invalid("atomic response is duplicated or lacks an outstanding request");
      atomic->cache_response = event.data;
      atomic->success = event.success;
      if (atomic->kind == AtomicKind::StoreConditional) {
        if (bool(event.success) != (event.data == 0) || bool(atomic->write_seen) != bool(event.success))
          return {CheckStatus::Violation, 0, "SC status does not match its observed write effect"};
      } else if (!event.success || !atomic->read_seen || event.data != atomic->old_data) {
        return {CheckStatus::Violation, 0, "atomic cache response differs from observed old word"};
      }
      atomic->response_seen = true;
    } else if (event.phase == 7) {
      if (!atomic->response_seen || (atomic->kind == AtomicKind::Rmw && !atomic->write_seen))
        return invalid("atomic lifecycle finished without its data effects/response");
      if (atomic->kind == AtomicKind::StoreConditional && event.data != atomic->cache_response)
        return {CheckStatus::Violation, 0, "SC architectural status differs from cache response"};
      atomic->response = event.data;
      atomic->finished = true;
      h.atomic_inflight.reset();
    } else if (event.phase == 8) {
      return unsupported("cancelled atomic lifecycle requires explicit recovery support");
    } else {
      return invalid("unknown atomic observation phase");
    }
  }
#else
  (void)hart;
  (void)state;
#endif
#ifdef CONFIG_DIFFTEST_ATOMICEVENT
  state.atomic.valid = 0; // Legacy response event is not a global-memory writer.
#endif
  return {};
}

void Runtime::release_store(Hart &hart, uint64_t uid) {
  auto store = hart.stores.find(uid);
  hart.instruction_stores.erase(store->second.id);
  store_uids_.erase(store->second.id);
  hart.stores.erase(store);
}

void Runtime::collect_released_stores() {
  for (const auto &id: checker_.take_released_stores()) {
    auto wire = store_uids_.find(id);
    if (wire == store_uids_.end()) {
      harts_.at(id.hart).atomics.erase(id);
      continue;
    }
    release_store(harts_.at(id.hart), wire->second);
  }
}

CheckResult Runtime::advance(uint64_t watermark) {
  transport_watermark_ = watermark;
  loads_by_cycle_.erase(loads_by_cycle_.begin(), loads_by_cycle_.upper_bound(watermark));
  writes_by_cycle_.erase(writes_by_cycle_.begin(), writes_by_cycle_.upper_bound(watermark));
  reserved_reads_by_cycle_.erase(reserved_reads_by_cycle_.begin(), reserved_reads_by_cycle_.upper_bound(watermark));
  ordering_pending_.clear();
  while (!events_.empty() && std::get<0>(events_.begin()->first) <= watermark) {
    auto &event = *events_.begin();
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
    reference_write_cycle_ = std::get<0>(event.first);
#endif
    ranks_consumed_ = 1;
    auto result = event.second({next_rank_, true});
    if (!result) {
      if (result.status != CheckStatus::Pending)
        failure_ = result;
      else
        ordering_pending_ = "cycle=" + std::to_string(std::get<0>(event.first)) + " " + result.message;
      return result;
    }
    if (ranks_consumed_ > std::numeric_limits<uint64_t>::max() - next_rank_)
      return invalid("observed memory rank space exhausted");
    next_rank_ += ranks_consumed_;
    const auto completed_key = event.first;
    events_.erase(events_.begin());
    if (std::get<1>(completed_key) == 2)
      groups_.erase({std::get<3>(completed_key), std::get<2>(completed_key)});
  }
  auto result = checker_.poll();
  collect_released_stores();
  if (!accepted(result))
    failure_ = result;
  return accepted(result) ? CheckResult{} : result;
}

CheckResult Runtime::capture(const std::vector<DiffTestState *> &states) {
  finalized_ = false;
  touched_cycles_.clear();
  for (auto &hart : harts_)
    hart.frame_ref_steps = 0;
  if (!failure_)
    return failure_;
  if (!covered())
    return coverage_;
  if (uc_profile_.kind == UcRamProfileKind::LinkNanExtraMemNative && !uc_memory_initialized_) {
    const auto initialized = seed_uc_zero_pages();
    if (!initialized) return failure_ = initialized;
  }
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
  const auto source = source_boundary().snapshot();
  if (!source.status)
    return failure_ = source.status;
#endif
#if NUM_CORES > 1 && defined(CONFIG_DIFFTEST_STORELOCALEVENT) && defined(CONFIG_DIFFTEST_LOADSNAPSHOTEVENT) && \
    defined(CONFIG_DIFFTEST_SBUFFEREVENT) && defined(CONFIG_DIFFTEST_TLBEVENT) &&                               \
    (defined(CONFIG_DIFFTEST_MEMORYFRAMEEVENT) ||                                                             \
     (defined(CONFIG_DIFFTEST_MEMORYTIMEEVENT) && defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT))) &&             \
    !defined(CONFIG_DIFFTEST_STOREEVENT) && !defined(CONFIG_DIFFTEST_BATCH) && !defined(CONFIG_DIFFTEST_REPLAY)
  if (states.empty() || states.size() != harts_.size())
    return invalid("runtime hart count differs from event producer");
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  auto &frame = states.front()->memory_frame;
  if (frame.valid) {
    if (frame_cycle_ && (frame.timestamp <= *frame_cycle_ || frame.timestamp - *frame_cycle_ != 1))
      return invalid("nonconsecutive simulation memory frame: previous=" + std::to_string(*frame_cycle_) +
                     " received=" + std::to_string(frame.timestamp));
    frame_cycle_ = frame.timestamp;
    frame.valid = 0;
    latest_cycle_ = *frame_cycle_;
    reference_memory_.begin_frame(*frame_cycle_);
  } else if (frame_cycle_) {
    return invalid("missing simulation memory frame");
  }
#else
  for (const auto *state: states)
    latest_cycle_ = std::max(latest_cycle_, state->memory_time.timestamp);
#endif
  // Existing ROB-allocation TLB clears cover every instruction, in rename-port
  // order. Preserve them for the independent translation checker.
  for (unsigned hart = 0; hart < states.size(); ++hart) {
    if (harts_[hart].done)
      continue;
    for (unsigned port = 0; port < CONFIG_DIFF_TLB_WIDTH; ++port) {
      auto &event = states[hart]->tlb[port];
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
      if (event.valid && !frame_cycle_)
        return invalid("TLB event arrived before the first simulation memory frame");
#endif
      if (event.valid && event.clear && !event.isFetch) {
        auto result = allocate(hart, event.id);
        if (!result)
          return result;
      }
    }
  }
  for (unsigned hart = 0; hart < states.size(); ++hart) {
    auto &h = harts_[hart];
    auto &state = *states[hart];
    for (const auto &commit : state.commit) {
      if (h.done || !commit.valid)
        continue;
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
      if (!frame_cycle_ || commit.timestamp > *frame_cycle_)
        return invalid("ROB retirement is outside the simulation memory frame");
#else
      timestamp(commit.timestamp);
#endif
    }
    for (unsigned port = 0; port < CONFIG_DIFF_STORE_LOCAL_WIDTH; ++port) {
      auto &event = state.store_local[port];
      if (!event.valid)
        continue;
      event.valid = 0;
      if (h.done)
        continue;
      auto stamped = timestamp_memory_event(event.timestamp);
      if (!stamped)
        return stamped;
      auto allocation = h.allocations.find(event.robidx);
      if (allocation == h.allocations.end())
        return invalid("StoreLocal lacks its ROB allocation");
      if (event.isVector || event.isUnaligned || event.wline || event.exception || !event.addressValid ||
          !event.dataValid) {
        h.unsupported_allocations[allocation->second] =
            "local store unsupported: hart=" + std::to_string(hart) + " uid=" + std::to_string(event.storeUid) +
            " addr=" + std::to_string(event.addr) + " vector=" + std::to_string(event.isVector) +
            " unaligned=" + std::to_string(event.isUnaligned) + " wline=" + std::to_string(event.wline) +
            " exception=" + std::to_string(event.exception) + " addressValid=" + std::to_string(event.addressValid) +
            " dataValid=" + std::to_string(event.dataValid) + " pmem=" + std::to_string(in_pmem(event.addr));
        continue;
      }
      if (allocation->second.uid <= h.last_local_po)
        return invalid("StoreLocal observations are not in increasing program order");
      h.last_local_po = allocation->second.uid;
      auto bound = bind_store(h, allocation->second, event.storeUid);
      if (!bound)
        return bound;
      auto &store = h.stores.at(event.storeUid);
      if (store.recorded || store.excluded_io)
        return invalid("duplicate local store commit");
      if (!event.mask || (event.addr & 15) || event.cacheable > 1)
        return invalid("StoreLocal has an invalid scalar byte range or cacheability");
      if (event.cacheable && h.pending_cacheable_stores == max_pending_cacheable_stores)
        return {CheckStatus::Incomplete, 0, "pending cacheable StoreLocal bound exceeded"};
      if (transport_watermark_ && event.timestamp <= *transport_watermark_)
        return invalid("local commit arrived behind completed transport watermark");
      store.cacheable = event.cacheable != 0;
      store.local_cycle = event.timestamp;
      if (!in_pmem(event.addr)) {
        // Uncached device stores have no GlobalMem/SbufferCommit. Accept only
        // a matching skipped retirement, outside coherent RAM coverage.
        if (store.cacheable || store.uc_requested)
          return invalid("StoreLocal classifies an excluded device as RAM");
        store.excluded_io = true;
        store.excluded_io_address = event.addr;
        store.excluded_io_cycle = event.timestamp;
        store.excluded_io_mask = event.mask;
        continue;
      }
      if (store.cacheable && store.uc_requested)
        return invalid("cacheable StoreLocal has an uncached request");
      if (store.effect_recorded) {
        const auto local_mask = mask_bytes(event.mask, 16);
        if (store.memory.address != event.addr || store.memory.mask != local_mask)
          return {CheckStatus::Violation, 0, "late StoreLocal address/mask differs from its physical RAM effect"};
        for (size_t byte = 0; byte < local_mask.size(); ++byte)
          if (local_mask[byte] && store.memory.bytes[byte] != event.data[byte])
            return {CheckStatus::Violation, 0, "late StoreLocal bytes differ from its physical RAM effect"};
        store.recorded = true;
        continue;
      }
      store.memory.po = store.id.uid;
      store.memory.address = event.addr;
      store.memory.bytes.assign(event.data, event.data + 16);
      store.memory.mask = mask_bytes(event.mask, 16);
      auto result = checker_.memory_writer(store.id, store.memory.writer);
      if (!result)
        return result;
      store.operation.id = store.id;
      store.operation.store = true;
      store.operation.address = store.memory.address;
      store.operation.byte_mask = store.memory.mask;
      result = checker_.record_store(store.memory, store.operation, StoreVerification::AwaitingReference);
      if (!accepted(result))
        return result;
      store.recorded = true;
      if (store.cacheable) {
        h.cacheable_stores[cache_line_address(event.addr)].push_back(event.storeUid);
        ++h.pending_cacheable_stores;
      }
    }
    for (unsigned port = 0; port < CONFIG_DIFF_LOAD_SNAPSHOT_WIDTH; ++port) {
      auto &event = state.load_snapshot[port];
      if (!event.valid)
        continue;
      event.valid = 0;
      if (h.done)
        continue;
      auto stamped = timestamp_memory_event(event.timestamp);
      if (!stamped)
        return stamped;
      if (event.clear)
        continue; // Allocation identity is supplied for every instruction above.
      auto allocation = h.allocations.find(event.robidx);
      if (allocation == h.allocations.end())
        return invalid("load sample lacks ROB generation");
      if (event.sampleKind != 1 || !in_pmem(event.paddr)) {
        h.unsupported_allocations[allocation->second] =
            "load snapshot kind or address is outside scalar memory coverage";
        continue;
      }
      h.unsupported_allocations.erase(allocation->second);
      if (transport_watermark_ && event.timestamp <= *transport_watermark_)
        return invalid("load sample arrived behind completed transport watermark");
      const EventKey sample_key{event.timestamp, 1, allocation->second.uid, hart};
      if (events_.count(sample_key))
        return invalid("multiple load samples share an instruction/cycle without a subaccess identity");
      auto previous = h.loads.find(allocation->second);
      if (previous != h.loads.end()) {
        previous->second->cancelled = true;
        if (previous->second->observed) {
          auto result = checker_.cancel_load(previous->second->operation.id, previous->second->operation.attempt);
          if (!accepted(result))
            return result;
        }
      }
      auto load = std::make_shared<Load>();
      load->operation.id = allocation->second;
      load->operation.attempt = h.attempts[allocation->second]++;
      load->operation.address = event.paddr;
      load->operation.byte_mask = mask_bytes(event.mask, 16);
      load->operation.load = true;
      load->operation.source_kind = ReadSourceKind::ModeledWitness;
      load->actual.assign(event.data, event.data + 16);
      load->source_cycle = event.timestamp;
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
      load->source_id = event.sourceId;
      load->source_sequence = event.sourceSequence;
#endif
      h.loads[allocation->second] = load;
      loads_by_cycle_[event.timestamp].push_back(load);
      events_.emplace(sample_key, [this, load](ObservationTime time) { return observe(load, time); });
    }
    for (unsigned port = 0; port < CONFIG_DIFF_SBUFFER_WIDTH; ++port) {
      auto &event = state.sbuffer[port];
      if (!event.valid)
        continue;
      event.valid = 0;
      if (!event.groupId || !event.memberCount || !event.lastStoreUid || !event.mask ||
          event.addr != cache_line_address(event.addr))
        return invalid("Sbuffer completion has an invalid line or store group identity");
      if (event.memberCount > max_pending_cacheable_stores)
        return {CheckStatus::Incomplete, 0, "Sbuffer completion exceeds the StoreLocal bound"};
      const auto key = std::make_pair(hart, event.groupId);
      auto member = groups_.try_emplace(key);
      if (!member.second)
        return invalid("duplicate queued Sbuffer transaction identity");
      auto &group = member.first->second;
      if (transport_watermark_ && event.timestamp <= *transport_watermark_)
        return invalid("global completion arrived behind completed transport watermark");
      auto stamped = timestamp_memory_event(event.timestamp);
      if (!stamped)
        return stamped;
      group.hart = hart;
      group.id = event.groupId;
      group.cycle = event.timestamp;
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
      group.source_id = event.sourceId;
      group.source_sequence = event.sourceSequence;
#endif
      group.address = event.addr;
      group.member_count = event.memberCount;
      group.last_store_uid = event.lastStoreUid;
      group.bytes.assign(event.data, event.data + cache_line_bytes);
      group.mask = mask_bytes(event.mask, cache_line_bytes);
      group.writers.assign(event.byteWriterUid, event.byteWriterUid + cache_line_bytes);
      // Refill-only bytes are not logical writes. Keep group.mask intact so
      // complete_group still rejects missing provenance for required bytes.
      observe_write(group.cycle, hart, group.address, logical_store_mask(group.mask, group.writers));
      auto inserted =
          events_.emplace(EventKey{event.timestamp, 2, event.groupId, hart},
                          [this, key](ObservationTime time) { return complete_group(groups_.at(key), time); });
      if (!inserted.second)
        return invalid("duplicate global completion event ordering key");
    }
    auto atomic_result = capture_atomics(hart, state);
    if (!atomic_result)
      return atomic_result;
  }
  auto uc_result = capture_native_uc(states);
  if (!uc_result)
    return failure_ = uc_result;
  uc_result = capture_uc_inputs();
  if (!uc_result)
    return uc_result;
  // Audit after collecting every hart: the result must not depend on which
  // hart's packet happened to be visited first in this capture.
  for (uint64_t cycle : touched_cycles_) {
    auto writes = writes_by_cycle_.find(cycle);
    if (writes == writes_by_cycle_.end())
      continue;
    auto loads = loads_by_cycle_.find(cycle);
    auto reserved = reserved_reads_by_cycle_.find(cycle);
    for (const auto &write : writes->second) {
      if (loads != loads_by_cycle_.end())
        for (const auto &weak : loads->second) {
          auto load = weak.lock();
          if (load && (load->operation.id.hart != write.hart || load->qualified_uc || write.qualified_uc) &&
              !load->cancelled &&
              overlap(write.address, write.mask, load->operation.address, load->operation.byte_mask))
            load->coverage_reason = (load->qualified_uc || write.qualified_uc)
                ? "INCOMPLETE_ORDER: overlapping same-cycle UC read/write lacks arbitration order"
                : "INCOMPLETE_ORDER: simultaneous cross-hart read/write lacks arbitration order";
        }
      if (reserved != reserved_reads_by_cycle_.end())
        for (const auto &weak : reserved->second) {
          auto atomic = weak.lock();
          if (atomic && atomic->id.hart != write.hart &&
              overlap(write.address, write.mask, atomic->address, mask_bytes(atomic->mask, 8)))
            atomic->coverage_reason = "INCOMPLETE_ORDER: simultaneous LR/remote write lacks arbitration order";
        }
    }
  }
  if (!covered())
    return coverage_;
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  const auto memory_closed = frame_cycle_;
#else
  // Native UC and pre-frame builds attest every required producer separately.
  if (latest_cycle_ == 0)
    return {};
  const auto memory_closed = uc_effective_watermark(source.closed_through);
#endif
  if (!memory_closed)
    return {};
  auto result = advance(*memory_closed);
  return result.status == CheckStatus::Pending ? CheckResult{} : result;
#else
  (void)states;
  return unsupported(
      "multicore RVWMO requires qualified StoreLocal/Sbuffer producers and a memory frame or source prefixes");
#endif
}

CheckResult Runtime::before_commit(unsigned hart, unsigned port, DiffTestState &state, RefProxy &reference) {
  if (!failure_)
    return failure_;
  if (!covered())
    return coverage_;
  if (harts_.at(hart).done)
    return {};
#if NUM_CORES > 1 && defined(CONFIG_DIFFTEST_LOADEVENT) && \
    (defined(CONFIG_DIFFTEST_MEMORYFRAMEEVENT) || defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT))
  auto &h = harts_.at(hart);
  const auto &commit = state.commit[port];
  if (h.active)
    return invalid("previous reference instruction has not completed");
  const bool is_atomic = (commit.instr & 0x7f) == 0x2f;
  const unsigned atomic_function = commit.instr >> 27;

  auto allocation = h.allocations.find(commit.tlbId);
  if (allocation == h.allocations.end())
    return unsupported("retirement lacks complete allocation identity stream");
  bool excluded_io = false;
  if (commit.skip && commit.isStore) {
    const auto store = h.instruction_stores.find(allocation->second);
    excluded_io = store != h.instruction_stores.end() && h.stores.at(store->second).excluded_io;
  }
  bool qualified_uc = false;
  if (commit.skip && uc_profile_.kind != UcRamProfileKind::Disabled) {
    if (commit.isLoad) {
      const auto load = h.loads.find(allocation->second);
      qualified_uc = load != h.loads.end() && load->second->qualified_uc;
    } else if (commit.isStore) {
      const auto store = h.instruction_stores.find(allocation->second);
      qualified_uc = store != h.instruction_stores.end() && h.stores.at(store->second).qualified_uc;
    }
  }
  if ((commit.skip && !excluded_io && !qualified_uc) || commit.special ||
      (qualified_uc && (commit.fpwen || commit.vecwen || commit.v0wen || is_atomic)) ||
      (commit.nFused && (commit.skip || commit.isLoad || commit.isStore || !scalar_alu(commit.instr))))
    return unsupported("retirement lacks complete semantics: pc=" + std::to_string(commit.pc) +
                       " instr=" + std::to_string(commit.instr) + " skip=" + std::to_string(commit.skip) +
                       " fused=" + std::to_string(commit.nFused) + " special=" + std::to_string(commit.special) +
                       " isStore=" + std::to_string(commit.isStore));
  auto unsupported_instruction = h.unsupported_allocations.find(allocation->second);
  if (unsupported_instruction != h.unsupported_allocations.end())
    return unsupported(unsupported_instruction->second);
  Active active;
  active.qualified_uc = qualified_uc;
  active.instruction.hart = hart;
  active.instruction.uid = allocation->second.uid;
  active.instruction.pc = commit.pc;
  active.instruction.instruction = commit.instr;
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
  active.retirement_source_cycle = commit.timestamp;
  active.retirement_source_id = commit.sourceId;
  active.retirement_source_sequence = commit.sourceSequence;
#endif
  // The simulator's explicit exit marker is not an ISA memory operation.
  const bool exit_marker = (commit.instr & 0x7f) == 0x6b && state.trap.hasTrap && state.trap.pc == commit.pc;
  if (exit_marker) {
    active.instruction.dependencies.provided = true;
  } else {
    // Keep the legacy path out of the BOOM native CSR post-state profile.
    if (is_sstatus_csr_instruction(commit.instr))
      return unsupported("legacy RVWMO sstatus retirement is outside the native CSR post-state profile");
    auto decoded = decode_dependencies(commit.instr, active.instruction.dependencies);
    if (!decoded)
      return unsupported(decoded.message);
    // In the coherent-RAM checker, a full platform fence retains its complete
    // R/W constraint. Device-domain ordering is outside this verdict.
    auto &dependencies = active.instruction.dependencies;
    if (dependencies.fence && dependencies.fence_predecessor == 15 && dependencies.fence_successor == 15) {
      dependencies.fence_predecessor = 3;
      dependencies.fence_successor = 3;
    }
  }
  if (is_atomic) {
    const bool lr = atomic_function == 2;
    const bool sc = atomic_function == 3;
    if (!lr && !reference.supports_atomic_store())
      return unsupported("reference lacks independent atomic store-log support");
    const unsigned width = (commit.instr >> 12) & 7;
    if (width != 2 && width != 3)
      return unsupported("atomic width is outside W/D coverage");
    switch (atomic_function) {
      case 0: case 1: case 2: case 3: case 4: case 8: case 12: case 16: case 20: case 24: case 28: break;
      default: return unsupported("atomic opcode is not covered");
    }
    auto found = h.atomics.find(allocation->second);
    if (found == h.atomics.end() || !found->second->finished ||
        ((!sc || found->second->success) && !found->second->observed))
      return pending("atomic retirement awaits its ordered effect and completed response");
    auto atomic = found->second;
    if (!atomic->coverage_reason.empty())
      return unsupported(atomic->coverage_reason);
    const auto kind = lr ? AtomicKind::LoadReserved : sc ? AtomicKind::StoreConditional : AtomicKind::Rmw;
    if (atomic->kind != kind)
      return invalid("atomic lifecycle kind differs from encoded instruction");
    const size_t size = width == 2 ? 4 : 8;
    const size_t offset = atomic->mask == 0xf0 ? 4 : 0;
    if ((size == 8 && atomic->mask != 0xff) || (size == 4 && atomic->mask == 0xff))
      return invalid("atomic observation width differs from encoded instruction");
    const bool aq = bool(commit.instr & (1u << 26));
    const bool rl = bool(commit.instr & (1u << 25));
    MemoryOperation operation;
    if (sc) {
      if (!reference.set_sc_result(commit.pc, atomic->response))
        return unsupported("reference cannot consume the selected SC result");
      active.instruction.failed_sc = !atomic->success;
      if (atomic->success) {
        operation.id = atomic->id;
        operation.address = atomic->address;
        operation.byte_mask = mask_bytes(atomic->mask, 8);
        operation.store = operation.sc = true;
      }
    } else {
      const uint64_t old = atomic->old_data >> (offset * 8);
      const uint64_t response = size == 4 ? uint64_t(int64_t(int32_t(old))) : old;
      if (atomic->response != response)
        return {CheckStatus::Violation, 0, "atomic response differs from observed old value"};
      std::vector<uint8_t> candidate;
      auto result = checker_.get_reference_candidate_load(atomic->id, atomic->attempt, candidate);
      if (!result)
        return result;
      result = h.reader.begin({ReferenceAccess{atomic->address + offset,
                                             {candidate.begin() + offset, candidate.begin() + offset + size}}});
      if (!result)
        return result;
      if (!reference.set_load_reader(&ReferenceRead::read, &h.reader)) {
        h.reader.finish();
        return unsupported("reference lacks atomic memory-read callback");
      }
      operation = atomic->load->operation;
      active.reader = true;
      active.load = atomic->load;
    }
    // LR.rl alone and SC.aq alone do not establish release/acquire annotations.
    operation.acquire = sc ? (aq && rl) : aq;
    operation.release = lr ? (aq && rl) : rl;
    operation.rcsc = operation.acquire || operation.release;
    if (!sc || atomic->success)
      active.instruction.memory.push_back(operation);
    active.atomic = atomic;
    active.instruction_count = 1;
    h.active = std::move(active);
    return {};
  }
  const auto access = scalar_access(commit.instr);
  if (bool(commit.isLoad) != (access == ScalarAccess::Read) || bool(commit.isStore) != (access == ScalarAccess::Write))
    return invalid("retirement memory classification differs from encoded instruction: hart=" + std::to_string(hart) +
                   " pc=" + std::to_string(commit.pc) + " instruction=" + std::to_string(commit.instr));
  const auto &load_event = state.load[port];
  if (commit.isStore && load_event.valid && load_event.isLoad)
    return invalid("scalar retirement unexpectedly combines load and store effects");
  if (load_event.valid && (load_event.isAtomic || load_event.isVLoad || commit.fpwen))
    return unsupported("atomic, floating-point or vector memory instruction lacks runtime coverage");
  // The actual ROB suppresses LoadEvent.valid for skipped loads, while its
  // commit.isLoad classification remains present. Only qualified RV64 LD can
  // obtain its access from the exact bound sample in that ABI case.
  const bool uc_ld_without_metadata = qualified_uc && commit.skip && commit.isLoad && !load_event.valid;
  if (uc_ld_without_metadata && (commit.isRVC || (commit.instr & 0x707f) != 0x3003))
    return unsupported("skipped UC load without legacy metadata requires an uncompressed RV64 LD");
  if ((load_event.valid && load_event.isLoad) || uc_ld_without_metadata) {
    auto sample = h.loads.find(allocation->second);
    if (sample == h.loads.end() || !sample->second->observed)
      return pending("retired load awaits ordered final-attempt sample: hart=" + std::to_string(hart) +
                     " pc=" + std::to_string(commit.pc) + " rob=" + std::to_string(commit.tlbId) + " uid=" +
                     std::to_string(allocation->second.uid) + " present=" + std::to_string(sample != h.loads.end()) +
                     " sampleCycle=" + (sample == h.loads.end() ? "absent" : std::to_string(sample->second->source_cycle)) +
                     " memoryClosed=" + (transport_watermark_ ? std::to_string(*transport_watermark_) : "absent") +
                     " sourceClock=" + std::to_string(latest_cycle_) + " pending=" + ordering_pending_);
    auto load = sample->second;
#ifdef DIFFTEST_S_UC_NATIVE_V1
    if (load->external_effect) {
      const auto &effect = *load->external_effect;
      const auto proof = uc_profile_.native_bridge->validate_qualified_effect(effect.request.key,
                                                                           effect.proof.endpoint_effect);
      if (!proof) return proof;
    }
#endif
    if (!load->coverage_reason.empty())
      return unsupported(load->coverage_reason);
    if (!uc_ld_without_metadata &&
        (load_event.opType > 6 || (load_event.opType & 3) > 3 || load_event.paddr2Valid))
      return unsupported("scalar load operation or split access lacks runtime coverage");
    const size_t size = uc_ld_without_metadata ? 8 : size_t(1) << (load_event.opType & 3);
    uint64_t address = uc_ld_without_metadata ? 0 : load_event.paddr;
    if (uc_ld_without_metadata) {
      if (load->operation.byte_mask.size() != 16 || load->operation.address % 16 != 0)
        return invalid("qualified UC LD sample has an invalid physical block");
      const uint64_t mask = enabled_byte_mask(load->operation.byte_mask);
      if (mask != 0x00ff && mask != 0xff00)
        return invalid("qualified UC LD sample must cover exactly one aligned eight-byte access");
      address = load->operation.address + (mask == 0xff00 ? 8 : 0);
    }
    if (address < load->operation.address || address - load->operation.address + size > 16 || address % size != 0 ||
        !in_pmem(address) || !in_pmem(address + size - 1))
      return unsupported("scalar load range is unaligned, split or outside modeled memory");
    // A remote source may await another hart's REF step. Candidate bytes let REF
    // advance; Checker retains final validation until every selected source is audited.
    std::vector<uint8_t> candidate;
    auto result = load->qualified_uc
                      ? checker_.get_reference_candidate_load(load->operation.id, load->operation.attempt, candidate)
                      : checker_.get_local_overlay_load(load->operation.id, load->operation.attempt, candidate);
    if (!result)
      return result;
    const size_t offset = address - load->operation.address;
    for (size_t byte = 0; byte < 16; ++byte)
      if (bool(load->operation.byte_mask[byte]) != (byte >= offset && byte < offset + size))
        return invalid("final scalar load sample mask differs from retired access");
    std::vector<uint8_t> bytes(candidate.begin() + offset, candidate.begin() + offset + size);
    result = h.reader.begin({ReferenceAccess{address, std::move(bytes)}});
    if (!result)
      return result;
    if (!reference.set_load_reader(&ReferenceRead::read, &h.reader)) {
      h.reader.finish();
      return unsupported("reference model lacks independent scalar memory-read callback");
    }
    active.reader = true;
    active.load = load;
    active.instruction.memory.push_back(load->operation);
  } else if (commit.isLoad) {
    return unsupported("retired memory read lacks scalar load metadata");
  }
  if (commit.isStore && !excluded_io) {
    auto found = h.instruction_stores.find(allocation->second);
    if (found == h.instruction_stores.end())
      return unsupported("retired store lacks a single scalar allocation identity");
    active.store_uid = found->second;
    const auto &store = h.stores.at(active.store_uid);
    if (!store.recorded)
      return pending("retired store awaits its local commit observation");
    if (!store.cacheable && !store.qualified_uc)
      return unsupported("retired uncached RAM store lacks a qualified write effect");
    if (!reference.supports_store_step())
      return unsupported("reference lacks difftest_exec_store_v1");
    if (store.external_effect) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
      if (store.external_effect->request.device) {
        if (commit.isRVC || (commit.instr & 0x707f) != 0x3023)
          return unsupported("device-classified ordinary RAM store requires an uncompressed RV64 SD");
        const auto &effect = *store.external_effect;
        const auto proof = uc_profile_.native_bridge->validate_qualified_effect(effect.request.key,
                                                                             effect.proof.endpoint_effect);
        if (!proof) return proof;
        active.uc_store_effect = store.external_effect;
      }
#endif
    }
    auto qualified = validate_native_uc_store(active);
    if (!qualified)
      return qualified;
    active.instruction.memory.push_back(store.operation);
  }
  active.instruction_count = unsigned(commit.nFused) + 1;
  active.is_rvc = commit.isRVC;
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
  if (semantic_export_enabled_ && commit.nFused)
    active.checked_fused_retirement = CheckedFusedRetirement{
        hart, commit.pc, commit.instr, commit.nFused, bool(commit.isRVC), port,
        commit.timestamp, commit.sourceId, commit.sourceSequence, {}};
#endif
  if (commit.nFused && !reference.set_instruction_observer(&Runtime::observe_reference_instruction, &h))
    return unsupported("fused retirement requires reference instruction observation");
  h.active = std::move(active);
  return {};
#else
  (void)hart;
  (void)port;
  (void)state;
  (void)reference;
  return unsupported("reference retirement ABI lacks scalar load capability");
#endif
}
void Runtime::observe_reference_instruction(void *context, uint64_t pc, uint32_t instruction) {
  auto &hart = *static_cast<Hart *>(context);
  if (hart.active && hart.active->reference_instructions.size() <= hart.active->instruction_count)
    hart.active->reference_instructions.emplace_back(pc, instruction);
}

CheckResult Runtime::execute_reference(unsigned hart, RefProxy &reference) {
  auto &active = harts_.at(hart).active;
  if (!active)
    return invalid("REF execution has no active retirement packet");
  if (!active->store_uid) {
    reference.ref_exec(1);
    return {};
  }
  if (active->reference_store)
    return invalid("REF store was stepped more than once");
  StoreTrace trace;
  if (reference.exec_store(active->instruction.pc, trace.address, trace.data, trace.mask)) {
    std::ostringstream message;
    message << "REF did not return one store trace: hart=" << hart << " storeUid=" << active->store_uid
            << " pc=0x" << std::hex << active->instruction.pc;
    return {CheckStatus::Violation, 0, message.str()};
  }
  active->reference_store = trace;
  return {};
}

CheckResult Runtime::note_reference_step(unsigned hart) {
  auto &h = harts_.at(hart);
  if (!h.active)
    return failure_ = invalid("REF execution has no active retirement packet");
  if (h.ref_instructions == std::numeric_limits<uint64_t>::max() ||
      h.frame_ref_steps == std::numeric_limits<uint64_t>::max())
    return failure_ = invalid("REF instruction counter exhausted");
  ++h.ref_instructions;
  ++h.frame_ref_steps;
  return {};
}

CheckResult Runtime::note_arch_compare(unsigned hart, uint64_t retired_instructions) {
  auto &h = harts_.at(hart);
  // skip_one synchronizes REF from DUT and cannot earn an independent compare.
  if (!h.frame_ref_steps)
    return {};
  if (h.frame_ref_steps > retired_instructions)
    return failure_ = invalid("REF steps exceed the architecture-compare retirement group");
  if (h.frame_ref_steps > std::numeric_limits<uint64_t>::max() - h.arch_compares)
    return failure_ = invalid("independent architecture-compare counter exhausted");
  h.arch_compares += h.frame_ref_steps;
  h.frame_ref_steps = 0;
  return {};
}

CheckResult Runtime::after_commit(unsigned hart, RefProxy &reference) {
  auto &h = harts_.at(hart);
  if (!h.active)
    return {};
  auto active = std::move(*h.active);
  h.active.reset();
  std::vector<RetiredInstruction> fused_tail;
  if (active.instruction_count > 1) {
    reference.set_instruction_observer(nullptr, nullptr);
    if (active.reference_instructions.size() != active.instruction_count)
      return invalid("fused reference instruction count differs from retirement packet");
    uint64_t expected_pc = active.instruction.pc;
    for (unsigned index = 0; index < active.reference_instructions.size(); ++index) {
      const auto &observed = active.reference_instructions[index];
      uint32_t expanded = 0;
      if (observed.first != expected_pc || !fused_arithmetic(observed.second, expanded))
        return unsupported("fused packet contains nonsequential or unsupported arithmetic instructions");
      if (index == 0) {
        const bool observed_rvc = (observed.second & 3) != 3;
        if (observed_rvc != active.is_rvc || expanded != active.instruction.instruction)
          return {CheckStatus::Violation, 0, "first fused instruction differs from reference execution"};
        if (observed_rvc) {
          active.instruction.instruction = observed.second;
          auto decoded = decode_dependencies(observed.second, active.instruction.dependencies);
          if (!decoded)
            return unsupported(decoded.message);
        }
      } else {
        RetiredInstruction instruction;
        instruction.hart = hart;
        instruction.uid = active.instruction.uid + index;
        instruction.pc = observed.first;
        instruction.instruction = observed.second;
        auto decoded = decode_dependencies(instruction.instruction, instruction.dependencies);
        if (!decoded)
          return unsupported(decoded.message);
        fused_tail.push_back(std::move(instruction));
      }
      expected_pc += (observed.second & 3) == 3 ? 4 : 2;
    }
  }
  if (active.reader) {
    reference.set_load_reader(nullptr, nullptr);
    auto result = h.reader.finish();
    if (!result)
      return result;
  }
  if (active.store_uid) {
    auto result = confirm_reference_store(h, active);
    if (!result)
      return failure_ = result;
  }
  if (active.atomic && active.atomic->write_seen) {
    auto atomic = active.atomic;
    uint64_t address = atomic->address;
    uint64_t data = atomic->new_data;
    uint8_t mask = atomic->mask;
    // Compare only written bytes: MainPipe supplies the merged 64-bit word.
    uint64_t enabled = 0;
    for (unsigned byte = 0; byte < 8; ++byte)
      if ((mask >> byte) & 1)
        enabled |= UINT64_C(255) << (byte * 8);
    data &= enabled;
    if (reference.atomic_commit(&address, &data, &mask)) {
      std::ostringstream message;
      message << "REF AMO write differs from observed atomic write: hart=" << hart << std::hex
              << " pc=0x" << active.instruction.pc << " observed-address=0x" << atomic->address
              << " observed-data=0x" << (atomic->new_data & enabled) << " observed-mask=0x" << unsigned(atomic->mask)
              << " reference-address=0x" << address << " reference-data=0x" << data
              << " reference-mask=0x" << unsigned(mask);
      return {CheckStatus::Violation, 0, message.str()};
    }
    auto reference_store = atomic->store;
    for (unsigned byte = 0; byte < 8; ++byte)
      if (reference_store.mask[byte])
        reference_store.bytes[byte] = data >> (byte * 8);
    auto result = checker_.verify_store(atomic->id, reference_store);
    if (!accepted(result))
      return result;
    atomic->verified = true;
  }
  std::vector<RetiredLoad> loads;
  if (active.load) {
    active.load->retired = true;
    loads.push_back({active.load->operation.id, active.load->actual});
  }
  h.last_retired_uid = active.instruction.uid;
  if (active.instruction.memory.empty()) {
    auto found = h.instruction_stores.find({hart, 0, active.instruction.uid, 0});
    if (found != h.instruction_stores.end()) {
      const auto uid = found->second;
      const auto &store = h.stores.at(uid);
      if (store.excluded_io) {
        if (semantic_export_enabled_) {
          semantic_excluded_device_store_ = true;
          if (semantic_excluded_device_stores_.size() >= max_semantic_events) {
            semantic_export_overflow_ = true;
          } else {
            semantic_excluded_device_stores_.push_back({store.id, uid, active.instruction.pc,
                                                       active.instruction.instruction, store.excluded_io_address,
                                                       store.excluded_io_cycle, store.excluded_io_mask});
          }
        }
        release_store(h, uid);
      }
    }
  }
  auto result = checker_.retire(active.instruction, loads);
  if (!accepted(result)) {
    failure_ = result;
    return result;
  }
  for (const auto &instruction: fused_tail) {
    result = checker_.retire(instruction, {});
    if (!accepted(result)) {
      failure_ = result;
      return result;
    }
    h.last_retired_uid = instruction.uid;
  }
  if (semantic_export_enabled_) {
    const size_t accepted_instructions = 1 + fused_tail.size();
    if (accepted_instructions > UINT64_MAX - h.accepted_retirement_instructions)
      semantic_retirements_incomplete_ = true;
    else
      h.accepted_retirement_instructions += accepted_instructions;
    // Record every successfully checked instruction, including fused scalar
    // tails verified against the independent REF observer. The one physical
    // commit packet remains the source position of each fused instruction.
    const auto record_retirement = [&](const RetiredInstruction &instruction) {
      if (semantic_retirements_incomplete_)
        return;
      if (!active.retirement_source_cycle || !active.retirement_source_sequence ||
          semantic_retirements_.size() >= max_semantic_events ||
          h.semantic_retirement_ordinal == UINT64_MAX) {
        semantic_retirements_incomplete_ = true;
        return;
      }
      semantic_retirements_.push_back({{instruction.hart, 0, instruction.uid, 0},
          instruction.pc, instruction.instruction, active.retirement_source_cycle,
          active.retirement_source_id, active.retirement_source_sequence,
          h.semantic_retirement_ordinal++});
    };
    record_retirement(active.instruction);
    for (const auto &tail : fused_tail)
      record_retirement(tail);
    // This PC and byte footprint come from the independently accepted retired
    // instruction, not from a nearby retirement cycle or DUT load data.
    for (const auto &operation : active.instruction.memory) {
      if (operation.atomic || operation.lr || operation.sc ||
          operation.load == operation.store || semantic_export_overflow_)
        continue;
      if (semantic_retired_memories_.size() >= max_semantic_events ||
          !semantic_retired_memories_.emplace(operation.id, SemanticRetiredMemory{
              active.instruction.pc, active.instruction.instruction,
              active.retirement_source_cycle, operation.attempt, operation.address,
              enabled_byte_mask(operation.byte_mask)}).second)
        semantic_export_overflow_ = true;
    }
    if (active.load && !active.atomic && active.load->observed && !active.load->cancelled) {
      if (semantic_loads_.size() + semantic_groups_.size() == max_semantic_events) {
        semantic_export_overflow_ = true;
      } else if (!semantic_export_overflow_) {
        const auto &load = *active.load;
        semantic_loads_.push_back({load.operation.id, load.operation.attempt, load.source_cycle, load.source_id,
                                   load.source_sequence, load.operation.address,
                                   enabled_byte_mask(load.operation.byte_mask), load.external_effect});
      }
    }
    for (const auto &operation : active.instruction.memory)
      if (operation.store && !operation.atomic && !operation.sc && !semantic_export_overflow_) {
        if (retired_semantic_stores_.size() == max_semantic_events)
          semantic_export_overflow_ = true;
        else
          retired_semantic_stores_.insert(operation.id);
      }
  }
  if (active.load) {
    h.loads.erase(active.load->operation.id);
    h.attempts.erase(active.load->operation.id);
  }
  if (active.atomic && !active.atomic->write_seen)
    h.atomics.erase(active.atomic->id);
  collect_released_stores();
  record_checked_fused_retirement(active);
  return {};
}
void Runtime::record_checked_fused_retirement(Active &active) {
  if (!active.checked_fused_retirement || checked_fused_retirements_overflow_)
    return;
  if (active.reference_instructions.size() > max_checked_fused_instructions - checked_fused_instruction_count_) {
    checked_fused_retirements_overflow_ = true;
    return;
  }
  auto record = std::move(*active.checked_fused_retirement);
  record.reference_instructions = std::move(active.reference_instructions);
  checked_fused_instruction_count_ += record.reference_instructions.size();
  checked_fused_retirements_.push_back(std::move(record));
}
CheckResult Runtime::confirm_reference_store(Hart &hart, const Active &active) {
  auto &store = hart.stores.at(active.store_uid);
  if (!active.reference_store || store.ref_verified)
    return invalid("retired store lacks a unique independent REF trace");
  const auto &trace = *active.reference_store;
  if (!trace.mask || trace.address % 8 || (trace.address & ~UINT64_C(15)) != store.memory.address)
    return {CheckStatus::Violation, 0, "REF store address/mask is outside the observed StoreLocal span"};
  const auto offset = trace.address - store.memory.address;
  const auto size = store.memory.bytes.size();
  auto reference = store.memory;
  reference.mask = mask_bytes(uint64_t(trace.mask) << offset, size);
  reference.bytes.assign(size, 0);
  for (unsigned byte = 0; byte < 8; ++byte)
    if ((trace.mask >> byte) & 1)
      reference.bytes[offset + byte] = trace.data >> (8 * byte);
  auto result = checker_.verify_store(store.id, reference);
  if (!result)
    return result;
  if (semantic_export_enabled_ && !semantic_export_overflow_) {
    if (audited_semantic_stores_.size() == max_semantic_events)
      semantic_export_overflow_ = true;
    else
      audited_semantic_stores_.insert(store.id);
  }
  store.ref_verified = true;
  collect_released_stores();
  return {};
}

CheckResult Runtime::note_done(unsigned hart, int code) {
  auto &h = harts_.at(hart);
  if (h.done)
    return h.exit_code == code ? CheckResult{} : invalid("hart termination code changed");
  h.done = true;
  h.exit_code = code;
  h.end_uid = h.last_retired_uid;
  return {};
}
bool Runtime::all_done() const {
  return std::all_of(harts_.begin(), harts_.end(), [](const Hart &hart) { return hart.done; });
}
CheckResult Runtime::finish() {
  if (!failure_)
    return failure_;
  if (!all_done())
    return pending("INCOMPLETE_RUN: not every participating hart has terminated");
  if (!covered())
    return coverage_;
  if (!uc_inputs_.empty() || !uc_transactions_.empty())
    return pending("INCOMPLETE_RUN: UC requests await qualified completions");
#ifdef DIFFTEST_S_UC_NATIVE_V1
  if (uc_profile_.kind == UcRamProfileKind::LinkNanExtraMemNative) {
    if (sfuzz_uc_raw_poisoned_v1())
      return invalid("native UC raw transport is poisoned");
    const auto complete = uc_profile_.native_bridge->finish();
    if (!complete) return complete;
  }
#endif
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  if (!transport_watermark_ || *transport_watermark_ < last_effect_cycle_)
    return pending("INCOMPLETE_RUN: final simulation memory frame has not been captured");
#elif defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT)
  const auto source = source_boundary().snapshot();
  if (!source.status)
    return failure_ = source.status;
  if (!source.catalog_complete || !source.closed_through || *source.closed_through < last_effect_cycle_ || source.pending_prefixes)
    return pending("INCOMPLETE_RUN: required source prefixes or event deliveries have not closed");
#endif
  for (const auto &h : harts_) {
    if (h.atomic_inflight)
      return pending("INCOMPLETE_RUN: atomic lifecycle has not finished");
    for (const auto &entry : h.atomics)
      if (!entry.second->verified || entry.first.uid > h.end_uid)
        return pending("INCOMPLETE_RUN: atomic reference audit is incomplete");
  }
  for (const auto &h: harts_)
    for (const auto &entry: h.stores)
      if (entry.second.effect_recorded && !entry.second.recorded)
        return pending("INCOMPLETE_RUN: physical RAM write still awaits its bound StoreLocal");
      else if (entry.second.recorded && entry.second.id.uid > h.end_uid)
        return {CheckStatus::Unsupported, 0, "local store beyond the selected hart termination prefix"};
  for (auto &h: harts_)
    for (auto &entry: h.loads) {
      auto &load = entry.second;
      if (!load->retired && !load->cancelled) {
        load->cancelled = true;
        if (load->observed) {
          auto result = checker_.cancel_load(load->operation.id, load->operation.attempt);
          if (!accepted(result))
            return result;
        }
      }
    }
  // Hart retirement does not end memory execution: cache misses may still
  // complete later. Never close future source cycles while stores are pending.
#ifdef CONFIG_DIFFTEST_SOURCEPREFIXEVENT
  const auto memory_closed = uc_effective_watermark(source.closed_through);
  if (!memory_closed || *memory_closed < last_effect_cycle_)
    return pending("INCOMPLETE_RUN: native/legacy source or joined effect prefixes remain open");
  auto result = advance(*memory_closed);
  if (!result)
    return result;
#endif
  if (!events_.empty())
    return pending("INCOMPLETE_RUN: captured memory events await source-cycle closure");
  for (const auto &hart : harts_)
    if (hart.pending_cacheable_stores)
      return pending("INCOMPLETE_RUN: StoreLocal awaits Sbuffer completion");
  auto final_check = checker_.finalize();
  if (final_check)
    finalized_ = true;
  return final_check;
}

size_t Runtime::pending_atomics() const {
  size_t pending = 0;
  for (const auto &hart : harts_) {
    pending += hart.atomic_inflight != nullptr;
    for (const auto &entry : hart.atomics)
      pending += !entry.second->verified;
  }
  return pending;
}

bool Runtime::print_final_statistics() {
  if (!finalized_ || !failure_ || !covered() || statistics_emitted_)
    return false;
  statistics_emitted_ = true;
  print_native_uc_diagnostics("final");
  const auto &memory_statistics = checker_.memory_statistics();
  const auto &ppo_statistics = checker_.ppo_statistics();
  for (unsigned hart = 0; hart < harts_.size(); ++hart) {
    const auto memory = memory_statistics.find(hart);
    const CheckMemoryStatistics memory_stats = memory == memory_statistics.end() ? CheckMemoryStatistics{} : memory->second;
    const auto ppo = ppo_statistics.find(hart);
    const CheckPpoStatistics ppo_stats = ppo == ppo_statistics.end() ? CheckPpoStatistics{} : ppo->second;
    const auto &execution = harts_[hart];
    std::printf("RVWMO_HART_STATS_V1 hart=%u arch_compares=%llu ref_instructions=%llu "
                "ppo_retirements=%llu ppo_operations=%llu load_compares=%llu "
                "verified_stores=%llu store_audits=%llu cross_hart_reads=%llu\n",
                hart, static_cast<unsigned long long>(execution.arch_compares),
                static_cast<unsigned long long>(execution.ref_instructions),
                static_cast<unsigned long long>(ppo_stats.accepted_retirement_batches),
                static_cast<unsigned long long>(ppo_stats.accepted_memory_operations),
                static_cast<unsigned long long>(memory_stats.verified_load_operations),
                static_cast<unsigned long long>(memory_stats.verified_store_operations),
                static_cast<unsigned long long>(memory_stats.store_audits),
                static_cast<unsigned long long>(memory_stats.cross_hart_reads));
  }
#ifdef CONFIG_DIFFTEST_MEMORYFRAMEEVENT
  const auto closed_through = transport_watermark_;
  const size_t pending_prefixes = 0;
#elif defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT)
  const auto source = source_boundary().snapshot();
  const bool closed = source.status && source.catalog_complete && source.closed_through && !source.pending_prefixes &&
                      *source.closed_through >= last_effect_cycle_;
  const auto closed_through = closed ? source.closed_through : std::nullopt;
  const auto pending_prefixes = source.pending_prefixes;
#else
  const std::optional<uint64_t> closed_through;
  const size_t pending_prefixes = 0;
#endif
  std::printf("RVWMO_SESSION_STATS_V1 watermarked=%u closed_through=%llu last_effect_cycle=%llu "
              "pending_events=%llu pending_retirements=%llu pending_loads=%llu "
              "pending_stores=%llu pending_atomics=%llu all_harts_done=%u\n",
              static_cast<unsigned>(closed_through && *closed_through >= last_effect_cycle_),
              static_cast<unsigned long long>(closed_through.value_or(0)),
              static_cast<unsigned long long>(last_effect_cycle_),
              static_cast<unsigned long long>(events_.size() + pending_prefixes),
              static_cast<unsigned long long>(checker_.pending_retirements()),
              static_cast<unsigned long long>(checker_.pending_loads()),
              static_cast<unsigned long long>(memory_.pending_stores()),
              static_cast<unsigned long long>(pending_atomics()), static_cast<unsigned>(all_done()));
  std::fflush(stdout);
  return true;
}


#if NUM_CORES > 1 && defined(CONFIG_DIFFTEST_SOURCEPREFIXEVENT)
bool Runtime::print_observed_prefix_final() {
  if (observed_prefix_emitted_ || !statistics_emitted_ || !finalized_ || !failure_ || !covered() ||
      harts_.size() != 4 || !all_done())
    return false;
  for (const auto &hart : harts_)
    if (!hart.arch_compares || !hart.ref_instructions)
      return false;

  const auto source = source_boundary().snapshot();
  if (!source.status || !source.catalog_complete || !source.closed_through ||
      *source.closed_through < last_effect_cycle_)
    return false;
  const auto certified_closed = uc_effective_watermark(source.closed_through);
  if (!certified_closed || *certified_closed < last_effect_cycle_)
    return false;
  const size_t pending_events = events_.size() + source.pending_prefixes;
  const size_t pending_retirements = checker_.pending_retirements();
  const size_t pending_loads = checker_.pending_loads();
  const size_t pending_stores = memory_.pending_stores();
  const size_t atomics = pending_atomics();
  if (pending_events || pending_retirements || pending_loads || pending_stores || atomics)
    return false;

  std::ostringstream marker;
  marker << "RVWMO_PREFIX_FINAL_V1 {\"verdict\":\"PassObserved\","
            "\"scope\":\"observed_prefix_only\",\"harts\":[";
  for (unsigned hart = 0; hart < harts_.size(); ++hart) {
    if (hart)
      marker << ',';
    marker << "{\"hart\":" << hart << ",\"arch_compares\":" << harts_[hart].arch_compares
           << ",\"ref_instructions\":" << harts_[hart].ref_instructions << '}';
  }
  marker << "],\"watermarked\":1,\"closed_through\":" << *certified_closed
         << ",\"last_effect_cycle\":" << last_effect_cycle_
         << ",\"pending_events\":" << pending_events
         << ",\"pending_retirements\":" << pending_retirements
         << ",\"pending_loads\":" << pending_loads
         << ",\"pending_stores\":" << pending_stores
         << ",\"pending_atomics\":" << atomics
         << ",\"all_harts_done\":1,\"physical_drain_certified\":false}";
  observed_prefix_emitted_ = true;
  std::puts(marker.str().c_str());
  std::fflush(stdout);
  return true;
}

bool Runtime::export_semantic_observed_prefix() const {
  if (!semantic_export_enabled_ || !observed_prefix_emitted_ || !finalized_ || !all_done() || !failure_ || !covered())
    return false;
  const char *output_path = std::getenv("DIFFTEST_S_SEMANTIC_OUTPUT");
  const char *case_id = std::getenv("DIFFTEST_S_SEMANTIC_CASE_ID");
  const char *run_id = std::getenv("DIFFTEST_S_SEMANTIC_RUN_ID");
  const char *elf_hash = std::getenv("DIFFTEST_S_SEMANTIC_ELF_SHA256");
  const char *backend_hash = std::getenv("DIFFTEST_S_SEMANTIC_BACKEND_SHA256");
  const char *layout_hash = std::getenv("DIFFTEST_S_SEMANTIC_LAYOUT_SHA256");
  if (!output_path || *output_path != '/' || !case_id || !*case_id || !run_id || !*run_id ||
      !is_sha256(elf_hash) || !is_sha256(backend_hash) || !is_sha256(layout_hash)) {
    std::fprintf(stderr, "RVWMO semantic export skipped: invalid output path or case identity\n");
    return false;
  }

  const auto source = source_boundary().snapshot();
  if (!source.status || !source.catalog_complete || !source.closed_through || source.pending_prefixes ||
      *source.closed_through < last_effect_cycle_)
    return false;
  const auto producers = source_boundary().producer_watermarks();
  const bool complete_roster = producers.size() == source.expected_producers &&
      std::all_of(producers.begin(), producers.end(), [&](const SourceProducerWatermark &producer) {
        return producer.closed_through && *producer.closed_through >= last_effect_cycle_;
      });
  const bool native = uc_profile_.kind == UcRamProfileKind::LinkNanExtraMemNative;
  const auto certified_closed = uc_effective_watermark(source.closed_through);
  bool complete_external = !native;
#ifdef DIFFTEST_S_UC_NATIVE_V1
  std::vector<UcRawWatermark> external_producers;
  if (native) {
    external_producers = uc_profile_.native_bridge->producer_watermarks();
    const auto boundary = uc_profile_.native_bridge->snapshot();
    complete_external = bool(uc_profile_.native_bridge->finish()) && boundary.catalog_complete &&
        certified_closed && *certified_closed >= last_effect_cycle_ &&
        external_producers.size() == boundary.expected_producers &&
        complete_roster && std::all_of(external_producers.begin(), external_producers.end(),
            [&](const UcRawWatermark &entry) {
              return entry.reset_verified && entry.closed_through &&
                     *entry.closed_through >= *certified_closed;
            });
  }
#endif
  const unsigned epoch = source.reset_epoch_verified ? 1 : 0;
  bool invalid_event_source = false;
  bool invalid_physical_address = false;
  bool duplicate_logical_identity = false;
  bool missing_checked_store = false;
  bool missing_retirement_origin = false;
  bool invalid_checked_fused_source = false;
  std::set<std::tuple<unsigned, unsigned, uint64_t>> used_source_positions;
  std::set<std::pair<std::string, uint64_t>> used_external_positions;
  std::set<std::tuple<unsigned, uint64_t, uint32_t, uint32_t>> used_load_ids;
  std::set<std::tuple<bool, unsigned, uint64_t>> used_group_ids;
  std::vector<const SemanticLoad *> checked_loads;
  std::vector<const SemanticGroup *> checked_groups;
  std::vector<const CheckedFusedRetirement *> checked_fused_retirements;
  const auto source_is_recorded = [&](unsigned hart, unsigned id, uint64_t sequence, uint64_t cycle) {
    const auto found = std::find_if(producers.begin(), producers.end(), [&](const SourceProducerWatermark &producer) {
      return producer.hart == hart && producer.source_id == id;
    });
    return found != producers.end() && sequence && sequence <= found->event_sequence &&
           found->closed_through && cycle <= *found->closed_through &&
           used_source_positions.emplace(hart, id, sequence).second;
  };
  [[maybe_unused]] const auto external_source_is_recorded = [&](const std::shared_ptr<const UcJoinedEffect> &effect) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
    if (!native || !effect || !complete_external)
      return false;
    const auto &position = effect->proof.endpoint_effect;
    const auto mark = std::find_if(external_producers.begin(), external_producers.end(), [&](const auto &entry) {
      return entry.producer == position.producer;
    });
    return bool(uc_profile_.native_bridge->validate_qualified_effect(effect->request.key, position)) &&
        position.producer.name_space == SFUZZ_UC_GLOBAL_EXTERNAL &&
        position.producer.hart == SFUZZ_UC_GLOBAL_HART && position.producer.role == SFUZZ_UC_ENDPOINT &&
        position.epoch == 1 && effect->request.key.epoch == 1 &&
        effect->sample_cycle == position.cycle && effect->sample_edge == position.edge &&
        effect->sample_edge == (effect->request.write ? 0u : 1u) &&
        effect->request.mask == 0xff && uc_word_is_declared(effect->request.address) &&
        mark != external_producers.end() && mark->event_sequence >= position.sequence &&
        mark->closed_through && *mark->closed_through >= position.cycle &&
        used_external_positions.emplace(external_producer_name(position.producer), position.sequence).second;
#else
    (void)effect;
    return false;
#endif
  };
  const auto physical_span_is_valid = [](uint64_t address, uint64_t mask) {
    if (!mask || address > std::numeric_limits<uint64_t>::max() - 63)
      return false;
    for (unsigned byte = 0; byte < 64; ++byte)
      if ((mask >> byte & 1) && (address % 64 + byte >= 64 || !in_pmem(address + byte)))
        return false;
    return true;
  };
  for (const auto &load : semantic_loads_) {
    bool valid_source = false;
    if (load.external_effect) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
      const auto &effect = *load.external_effect;
      valid_source = external_source_is_recorded(load.external_effect) && !effect.request.write &&
          effect.request.allocation == load.id &&
          load.address == (effect.request.address & ~UINT64_C(15)) &&
          load.byte_mask == (UINT64_C(0xff) << (effect.request.address % 16));
#endif
    } else {
      valid_source = source_is_recorded(load.id.hart, load.source_id, load.source_sequence, load.source_cycle) &&
          !(native && uc_word_is_declared(load.address & ~UINT64_C(7)));
    }
    if (!valid_source) {
      invalid_event_source = true;
      continue;
    }
    if (!load.id.uid || !physical_span_is_valid(load.address, load.byte_mask)) {
      invalid_physical_address = true;
      continue;
    }
    if (!used_load_ids.emplace(load.id.hart, load.id.uid, load.attempt, load.id.subaccess).second) {
      duplicate_logical_identity = true;
      continue;
    }
    const auto origin = semantic_retired_memories_.find(load.id);
    if (origin == semantic_retired_memories_.end() ||
        origin->second.attempt != load.attempt || origin->second.address != load.address ||
        origin->second.byte_mask != load.byte_mask || !origin->second.retirement_source_cycle)
      missing_retirement_origin = true;
    checked_loads.push_back(&load);
  }
  for (const auto &group : semantic_groups_) {
    bool valid_source = false;
    if (group.external_effect) {
#ifdef DIFFTEST_S_UC_NATIVE_V1
      const auto &effect = *group.external_effect;
      valid_source = external_source_is_recorded(group.external_effect) && effect.request.write &&
          group.transaction_id == effect.request.key.transaction_uid &&
          group.hart == effect.request.key.hart && group.members.size() == 1 &&
          group.members.front() == effect.request.allocation &&
          group.address == effect.request.address && group.byte_mask == effect.request.mask;
#endif
    } else {
      valid_source = source_is_recorded(group.hart, group.source_id, group.source_sequence, group.source_cycle) &&
          !(native && uc_word_is_declared(group.address & ~UINT64_C(7)));
    }
    if (!valid_source) {
      invalid_event_source = true;
      continue;
    }
    if (!group.transaction_id || !physical_span_is_valid(group.address, group.byte_mask)) {
      invalid_physical_address = true;
      continue;
    }
    const bool checked = std::all_of(group.members.begin(), group.members.end(), [&](const OperationId &member) {
      return retired_semantic_stores_.count(member) && audited_semantic_stores_.count(member);
    });
    if (!checked || group.members.empty()) {
      missing_checked_store = true;
      continue;
    }
    if (!used_group_ids.emplace(bool(group.external_effect), group.hart, group.transaction_id).second) {
      duplicate_logical_identity = true;
      continue;
    }
    for (const auto &member : group.members) {
      const auto origin = semantic_retired_memories_.find(member);
      const auto visible = group.visible_member_masks.find(member);
      if (origin == semantic_retired_memories_.end() || !origin->second.retirement_source_cycle ||
          !origin->second.byte_mask || origin->second.address > UINT64_MAX - 63 ||
          visible == group.visible_member_masks.end() ||
          (visible->second & ~origin->second.byte_mask))
        missing_retirement_origin = true;
      else
        for (unsigned byte = 0; byte < 64; ++byte)
          if ((visible->second >> byte) & 1) {
            const uint64_t address = origin->second.address + byte;
            if (address < group.address || address >= group.address + 64 ||
                !((group.byte_mask >> (address - group.address)) & 1))
              missing_retirement_origin = true;
          }
    }
    checked_groups.push_back(&group);
  }
  for (const auto &retirement : checked_fused_retirements_) {
    // Only attest packets inside the same certified observation prefix.
    if (retirement.source_cycle > *source.closed_through)
      continue;
    const auto producer = std::find_if(producers.begin(), producers.end(), [&](const SourceProducerWatermark &entry) {
      return entry.hart == retirement.hart && entry.source_id == retirement.source_id;
    });
    // Source transport uses its stable source ordinal as the producer lane;
    // retirement.lane separately preserves the DUT commit port.
    if (producer == producers.end() || producer->kind != 1 || producer->lane != retirement.source_id ||
        !source_is_recorded(retirement.hart, retirement.source_id, retirement.source_sequence, retirement.source_cycle)) {
      invalid_checked_fused_source = true;
      continue;
    }
    checked_fused_retirements.push_back(&retirement);
  }
  bool retirement_trace_complete = !semantic_retirements_incomplete_ && !semantic_retirements_.empty();
  std::array<uint64_t, NUM_CORES> retired_counts{};
  std::set<std::pair<unsigned, uint64_t>> retirement_uids;
  std::map<std::tuple<unsigned, unsigned, uint64_t>, uint64_t> source_packets;
  for (const auto &retirement : semantic_retirements_) {
    const auto producer = std::find_if(producers.begin(), producers.end(), [&](const SourceProducerWatermark &item) {
      return item.hart == retirement.id.hart && item.source_id == retirement.source_id;
    });
    const auto packet = std::make_tuple(retirement.id.hart, retirement.source_id,
                                        retirement.source_sequence);
    const auto inserted = source_packets.emplace(packet, retirement.source_cycle);
    if (retirement.id.hart >= retired_counts.size() || !retirement.id.uid ||
        !retirement_uids.insert({retirement.id.hart, retirement.id.uid}).second ||
        producer == producers.end() || producer->kind != 1 ||
        retirement.source_sequence > producer->event_sequence ||
        !producer->closed_through || retirement.source_cycle > *producer->closed_through ||
        (!inserted.second && inserted.first->second != retirement.source_cycle) ||
        retirement.program_order != retired_counts[retirement.id.hart])
      retirement_trace_complete = false;
    if (retirement.id.hart < retired_counts.size())
      ++retired_counts[retirement.id.hart];
  }
  for (unsigned hart = 0; hart < harts_.size(); ++hart)
    if (!retired_counts[hart] ||
        retired_counts[hart] != harts_[hart].accepted_retirement_instructions ||
        retired_counts[hart] < harts_[hart].arch_compares)
      retirement_trace_complete = false;
  if (!source.reset_epoch_verified || !complete_roster)
    retirement_trace_complete = false;
  // Aggregate the enabled bytes by source cycle and physical line. A
  // scalar effect then needs one logarithmic lookup, even with many atomics.
  std::map<std::pair<uint64_t, uint64_t>, uint64_t> atomic_mask_by_cycle_line;
  bool invalid_atomic_span = false;
  for (const auto &atomic : semantic_atomic_effects_) {
    const unsigned offset = atomic.address % 64;
    if (!atomic.byte_mask || offset + (64 - __builtin_clzll(atomic.byte_mask)) > 64) {
      invalid_atomic_span = true;
      continue;
    }
    atomic_mask_by_cycle_line[{atomic.source_cycle, atomic.address / 64}] |= atomic.byte_mask << offset;
  }
  const auto overlaps_excluded_atomic = [&](uint64_t cycle, uint64_t address, uint64_t mask) {
    const auto found = atomic_mask_by_cycle_line.find({cycle, address / 64});
    return found != atomic_mask_by_cycle_line.end() &&
           (found->second & (mask << (address % 64))) != 0;
  };
  const bool atomic_scalar_overlap =
      std::any_of(checked_loads.begin(), checked_loads.end(), [&](const SemanticLoad *load) {
        return overlaps_excluded_atomic(load->source_cycle, load->address, load->byte_mask);
      }) || std::any_of(checked_groups.begin(), checked_groups.end(), [&](const SemanticGroup *group) {
        return overlaps_excluded_atomic(group->source_cycle, group->address, group->byte_mask);
      });
  const bool complete = source.reset_epoch_verified && complete_roster && complete_external && !semantic_export_overflow_ &&
                        !checked_fused_retirements_overflow_ && !invalid_checked_fused_source &&
                        !semantic_excluded_device_store_ && !atomic_scalar_overlap && !invalid_atomic_span &&
                        !invalid_event_source && !invalid_physical_address &&
                        !duplicate_logical_identity && !missing_checked_store &&
                        !missing_retirement_origin;
  std::ostringstream json;
  json << "{\"schema_version\":" << (native ? 2 : 1)
       << ",\"kind\":\"difftest-s-observed-prefix.v" << (native ? 2 : 1)
       << "\",\"scope\":\"observed_prefix_only\","
          "\"operation_scope\":\"scalar_load_store_only\",\"excluded_atomic_effect_count\":"
       << excluded_atomic_effect_count_ << ",\"excluded_device_store_count\":"
       << semantic_excluded_device_stores_.size() << ",\"certification_status\":\""
       << (complete ? "Complete" : "Incomplete")
       << "\",\"complete\":" << (complete ? "true" : "false")
       << ",\"physical_drain_certified\":false,\"source_clock\":\"difftest-source-cycle\",\"epoch\":" << epoch;
  json << ",\"retirement_source_diagnostic\":{\"records\":" << semantic_retirements_.size()
       << ",\"capture_incomplete\":" << (semantic_retirements_incomplete_ ? "true" : "false")
       << ",\"hart_records\":[";
  for (unsigned hart = 0; hart < harts_.size(); ++hart)
    json << (hart ? "," : "") << retired_counts[hart];
  json << "],\"accepted_retirements\":[";
  for (unsigned hart = 0; hart < harts_.size(); ++hart)
    json << (hart ? "," : "") << harts_[hart].accepted_retirement_instructions;
  json << "],\"architecture_compared\":[";
  for (unsigned hart = 0; hart < harts_.size(); ++hart)
    json << (hart ? "," : "") << harts_[hart].arch_compares;
  json << "]}";
  json << ",\"case_id\":";
  json_string(json, case_id);
  json << ",\"run_id\":";
  json_string(json, run_id);
  json << ",\"elf_sha256\":";
  json_string(json, elf_hash);
  json << ",\"backend_sha256\":";
  json_string(json, backend_hash);
  json << ",\"layout_sha256\":";
  json_string(json, layout_hash);
  json << ",\"closed_through\":" << certified_closed.value_or(0)
       << ",\"closed_through_cycle\":" << certified_closed.value_or(0)
       << ",\"last_effect_cycle\":" << last_effect_cycle_ << ",\"required_producers\":[";
  for (size_t index = 0; index < producers.size(); ++index) {
    if (index)
      json << ',';
    json_string(json, source_producer_name(producers[index].hart, producers[index].source_id).c_str());
  }
#ifdef DIFFTEST_S_UC_NATIVE_V1
  for (const auto &producer : external_producers) {
    json << ',';
    json_string(json, external_producer_name(producer.producer).c_str());
  }
#endif
  json << "],\"producer_watermarks\":{";
  for (size_t index = 0; index < producers.size(); ++index) {
    if (index)
      json << ',';
    const auto &producer = producers[index];
    json_string(json, source_producer_name(producer.hart, producer.source_id).c_str());
    json << ":{\"epoch\":" << epoch << ",\"source_clock\":\"difftest-source-cycle\",\"event_sequence\":"
         << producer.event_sequence << ",\"producer_kind\":" << producer.kind
         << ",\"producer_lane\":" << producer.lane << ",\"closed_through_cycle\":";
    if (producer.closed_through)
      json << *producer.closed_through;
    else
      json << "null";
    json << ",\"complete\":" << (producer.closed_through ? "true" : "false")
         << ",\"lossless\":" << (producer.closed_through ? "true" : "false") << '}';
  }
#ifdef DIFFTEST_S_UC_NATIVE_V1
  for (const auto &producer : external_producers) {
    json << ',';
    json_string(json, external_producer_name(producer.producer).c_str());
    json << ":{";
    write_external_identity(json, producer.producer);
    json << ",\"epoch\":" << producer.epoch << ",\"source_clock\":\"difftest-source-cycle\",\"event_sequence\":"
         << producer.event_sequence << ",\"closed_through_cycle\":";
    if (producer.closed_through) json << *producer.closed_through;
    else json << "null";
    const bool closed = producer.reset_verified && producer.closed_through.has_value();
    json << ",\"complete\":" << (closed ? "true" : "false")
         << ",\"lossless\":" << (closed ? "true" : "false") << '}';
  }
  if (native) {
    json << "},\"external_producers\":[";
    for (size_t index = 0; index < external_producers.size(); ++index) {
      if (index) json << ',';
      const auto &producer = external_producers[index].producer;
      json << "{\"producer_id\":";
      json_string(json, external_producer_name(producer).c_str());
      json << ',';
      write_external_identity(json, producer);
      json << '}';
    }
    json << "],\"uc_zero_pages\":[";
    for (size_t index = 0; index < uc_profile_.zero_pages.size(); ++index) {
      if (index) json << ',';
      json << uc_profile_.zero_pages[index];
    }
    json << "],\"uc_source_layout\":\"linknan-uc-passive-raw-v2\","
            "\"uc_route_proof_verified\":true,\"common_effect_phase_verified\":true";
  } else
#endif
    json << '}';
  json << ",\"events\":[";
  bool wrote_event = false;
  const auto write_source = [&](unsigned hart, unsigned id, uint64_t sequence, uint64_t cycle, uint64_t address,
                                uint64_t mask) {
    if (wrote_event)
      json << ',';
    wrote_event = true;
    json << "{\"hart\":" << hart << ",\"epoch\":" << epoch
         << ",\"source_clock\":\"difftest-source-cycle\",\"source_cycle\":" << cycle
         << ",\"source_id\":" << id << ",\"producer_id\":";
    json_string(json, source_producer_name(hart, id).c_str());
    json << ",\"producer_sequence\":" << sequence << ",\"physical_address\":"
         << address << ",\"address_is_physical\":true,\"byte_mask\":" << mask
         << ",\"final_attempt\":true";
  };
#ifdef DIFFTEST_S_UC_NATIVE_V1
  const auto write_uc_source = [&](unsigned hart, const UcJoinedEffect &effect) {
    if (wrote_event) json << ',';
    wrote_event = true;
    const auto &position = effect.proof.endpoint_effect;
    json << "{\"hart\":" << hart << ",\"epoch\":" << epoch
         << ",\"source_clock\":\"difftest-source-cycle\",\"source_cycle\":" << position.cycle
         << ",\"producer_id\":";
    json_string(json, external_producer_name(position.producer).c_str());
    json << ',';
    write_external_identity(json, position.producer);
    json << ",\"producer_sequence\":" << position.sequence
         << ",\"physical_address\":" << effect.request.address
         << ",\"address_is_physical\":true,\"byte_mask\":" << unsigned(effect.request.mask)
         << ",\"final_attempt\":true,\"sample_cycle\":" << effect.sample_cycle
         << ",\"sample_edge\":" << effect.sample_edge
         << ",\"transaction_namespace\":\"uc\",\"transaction_id\":" << effect.request.key.transaction_uid
         << ",\"allocation_uid\":" << effect.request.allocation.uid
         << ",\"route_proof\":{\"complete\":true,\"transaction_owner_hart\":" << effect.request.key.hart
         << ",\"transaction_epoch\":" << effect.request.key.epoch
         << ",\"transaction_uid\":" << effect.request.key.transaction_uid
         << ",\"allocation_uid\":" << effect.request.allocation.uid << '}';
  };
#endif
  for (const auto *observed : checked_loads) {
    const auto &load = *observed;
#ifdef DIFFTEST_S_UC_NATIVE_V1
    if (load.external_effect) write_uc_source(load.id.hart, *load.external_effect);
    else
#endif
      write_source(load.id.hart, load.source_id, load.source_sequence, load.source_cycle, load.address, load.byte_mask);
    json << ",\"kind\":\"retired_load_sample\",\"uid\":" << load.id.uid
         << ",\"attempt\":" << load.attempt << ",\"subaccess\":" << load.id.subaccess
         << ",\"retired\":true";
    const auto origin = semantic_retired_memories_.find(load.id);
    if (origin != semantic_retired_memories_.end())
      json << ",\"pc\":" << origin->second.pc
           << ",\"instruction\":" << origin->second.instruction
           << ",\"retirement_source_cycle\":" << origin->second.retirement_source_cycle;
    json << '}';
  }
  for (const auto *observed : checked_groups) {
    const auto &group = *observed;
    uint64_t generation = epoch;
#ifdef DIFFTEST_S_UC_NATIVE_V1
    if (group.external_effect) {
      write_uc_source(group.hart, *group.external_effect);
      generation = group.external_effect->request.allocation.uid;
    } else
#endif
    {
      write_source(group.hart, group.source_id, group.source_sequence, group.source_cycle, group.address, group.byte_mask);
      json << ",\"transaction_id\":" << group.transaction_id;
      if (native) json << ",\"transaction_namespace\":\"sbuffer\"";
    }
    json << ",\"kind\":\"store_publish_group\",\"allocation_generation\":" << generation << ",\"retired_members\":[";
    for (size_t index = 0; index < group.members.size(); ++index) {
      if (index)
        json << ',';
      const auto &member = group.members[index];
      const auto origin = semantic_retired_memories_.find(member);
      json << "{\"hart\":" << member.hart << ",\"uid\":" << member.uid
           << ",\"attempt\":" << (origin == semantic_retired_memories_.end() ? 0 : origin->second.attempt)
           << ",\"subaccess\":" << member.subaccess << ",\"retired\":true";
      if (origin != semantic_retired_memories_.end())
        json << ",\"pc\":" << origin->second.pc
             << ",\"instruction\":" << origin->second.instruction
             << ",\"retirement_source_cycle\":" << origin->second.retirement_source_cycle
             << ",\"physical_address\":" << origin->second.address
             << ",\"byte_mask\":" << group.visible_member_masks.at(member)
             << ",\"byte_provenance_verified\":true";
      json << '}';
    }
    json << "]}";
  }
  json << "],\"checked_fused_retirements_overflow\":" << (checked_fused_retirements_overflow_ ? "true" : "false")
       << ",\"checked_fused_retirements\":[";
  for (size_t index = 0; index < checked_fused_retirements.size(); ++index) {
    if (index)
      json << ',';
    const auto &retirement = *checked_fused_retirements[index];
    json << "{\"hart\":" << retirement.hart << ",\"pc\":" << retirement.pc
         << ",\"instruction\":" << retirement.instruction << ",\"n_fused\":" << retirement.n_fused
         << ",\"is_rvc\":" << (retirement.is_rvc ? "true" : "false") << ",\"lane\":" << retirement.lane
         << ",\"source_cycle\":" << retirement.source_cycle << ",\"source_id\":" << retirement.source_id
         << ",\"producer_id\":";
    json_string(json, source_producer_name(retirement.hart, retirement.source_id).c_str());
    json << ",\"producer_sequence\":" << retirement.source_sequence << ",\"reference_instructions\":[";
    for (size_t instruction_index = 0; instruction_index < retirement.reference_instructions.size(); ++instruction_index) {
      if (instruction_index)
        json << ',';
      const auto &instruction = retirement.reference_instructions[instruction_index];
      json << "{\"pc\":" << instruction.first << ",\"instruction\":" << instruction.second << '}';
    }
    json << "]}";
  }
  json << "],\"retirement_trace_complete\":" << (retirement_trace_complete ? "true" : "false");
  if (retirement_trace_complete) {
    json << ",\"retirement_accepted_counts\":[";
    for (unsigned hart = 0; hart < harts_.size(); ++hart)
      json << (hart ? "," : "") << harts_[hart].accepted_retirement_instructions;
    json << ']' << ",\"retirement_source_clock\":\"difftest-source-cycle\""
         << ",\"retirement_closed_through_cycle\":" << *source.closed_through
         << ",\"retirements\":[";
    for (size_t index = 0; index < semantic_retirements_.size(); ++index) {
      if (index)
        json << ',';
      const auto &retirement = semantic_retirements_[index];
      json << "{\"hart\":" << retirement.id.hart << ",\"epoch\":" << epoch
           << ",\"uid\":" << retirement.id.uid << ",\"pc\":" << retirement.pc
           << ",\"instruction\":" << retirement.instruction
           << ",\"source_cycle\":" << retirement.source_cycle
           << ",\"producer_id\":";
      json_string(json, source_producer_name(retirement.id.hart, retirement.source_id).c_str());
      json << ",\"producer_sequence\":" << retirement.source_sequence
           << ",\"program_order\":" << retirement.program_order << '}';
    }
    json << ']';
  }
  json << ",\"excluded_device_stores\":[";
  for (size_t index = 0; index < semantic_excluded_device_stores_.size(); ++index) {
    if (index)
      json << ',';
    const auto &store = semantic_excluded_device_stores_[index];
    json << "{\"hart\":" << store.id.hart << ",\"uid\":" << store.id.uid
         << ",\"store_uid\":" << store.store_uid << ",\"pc\":" << store.pc
         << ",\"instruction\":" << store.instruction
         << ",\"physical_address\":" << store.address
         << ",\"source_cycle\":" << store.source_cycle
         << ",\"byte_mask\":" << store.byte_mask << '}';
  }
  json << "],\"incomplete_reasons\":[";
  bool has_reason = false;
  const auto add_reason = [&](const char *reason) {
    if (has_reason)
      json << ',';
    has_reason = true;
    json_string(json, reason);
  };
  if (!source.reset_epoch_verified)
    add_reason("source_reset_epoch_unverified");
  if (!complete_roster)
    add_reason("producer_roster_incomplete");
  if (!complete_external)
    add_reason("external_uc_source_or_route_prefix_incomplete");
  if (semantic_export_overflow_)
    add_reason("semantic_event_limit_exceeded");
  if (checked_fused_retirements_overflow_)
    add_reason("checked_fused_retirement_limit_exceeded");
  if (invalid_checked_fused_source)
    add_reason("checked_fused_retirement_source_unverified");
  if (atomic_scalar_overlap)
    add_reason("atomic_scalar_same_cycle_overlap");
  if (invalid_atomic_span)
    add_reason("atomic_effect_crosses_cache_line");
  if (semantic_excluded_device_store_)
    add_reason("excluded_device_store_effect");
  if (duplicate_logical_identity)
    add_reason("duplicate_retired_operation_or_group");
  if (invalid_event_source)
    add_reason("event_source_identity_unverified");
  if (missing_checked_store)
    add_reason("store_retirement_or_ref_audit_missing");
  if (missing_retirement_origin)
    add_reason("retired_memory_pc_or_byte_provenance_missing");
  if (invalid_physical_address)
    add_reason("physical_address_unverified");
  json << "]}\n";
  std::string artifact_hash;
  if (!create_semantic_sidecar(output_path, json.str(), artifact_hash)) {
    std::fprintf(stderr, "RVWMO semantic export skipped: cannot exclusively create %s\n", output_path);
    return false;
  }
  std::ostringstream marker;
  marker << "RVWMO_SEMANTIC_EXPORT_V1 {\"kind\":\"difftest-s-observed-prefix.v" << (native ? 2 : 1)
         << "\","
            "\"scope\":\"observed_prefix_only\",\"operation_scope\":\"scalar_load_store_only\","
            "\"excluded_atomic_effect_count\":" << excluded_atomic_effect_count_
         << ",\"excluded_device_store_count\":" << semantic_excluded_device_stores_.size()
         << ",\"case_id\":";
  json_string(marker, case_id);
  marker << ",\"run_id\":";
  json_string(marker, run_id);
  marker << ",\"elf_sha256\":";
  json_string(marker, elf_hash);
  marker << ",\"backend_sha256\":";
  json_string(marker, backend_hash);
  marker << ",\"layout_sha256\":";
  json_string(marker, layout_hash);
  marker << ",\"artifact_sha256\":";
  json_string(marker, artifact_hash.c_str());
  marker << ",\"complete\":" << (complete ? "true" : "false")
         << ",\"closed_through_cycle\":" << certified_closed.value_or(0)
         << ",\"physical_drain_certified\":false}";
  std::puts(marker.str().c_str());
  std::fflush(stdout);
  return true;
}
#endif

} // namespace rvwmo
