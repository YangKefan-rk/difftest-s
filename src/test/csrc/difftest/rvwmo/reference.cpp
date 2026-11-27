#include "reference.h"
#include <algorithm>
#include <limits>
#include <utility>

namespace rvwmo {
CheckResult ReferenceRead::begin(std::vector<ReferenceAccess> accesses) {
  if (active_)
    return {CheckStatus::Invalid, 0, "reference memory instruction was not finalized"};
  if (accesses.empty())
    return {CheckStatus::Invalid, 0, "reference load has no validated access"};
  for (const auto &access: accesses)
    if (access.bytes.empty() || access.bytes.size() - 1 > std::numeric_limits<uint64_t>::max() - access.address)
      return {CheckStatus::Invalid, 0, "invalid validated reference access"};
  accesses_ = std::move(accesses);
  next_ = 0;
  error_ = {};
  active_ = true;
  return {};
}

bool ReferenceRead::read(void *context, uint64_t address, size_t size, uint8_t *bytes) {
  auto &self = *static_cast<ReferenceRead *>(context);
  if (!self.active_)
    return false;
  if (self.next_ >= self.accesses_.size() || self.accesses_[self.next_].address != address ||
      self.accesses_[self.next_].bytes.size() != size || !bytes) {
    self.error_ = {CheckStatus::Invalid, 0, "reference address, width or access count differs from validated load"};
    if (bytes)
      std::fill(bytes, bytes + size, 0);
    return true;
  }
  const auto &access = self.accesses_[self.next_++];
  std::copy(access.bytes.begin(), access.bytes.end(), bytes);
  return true;
}

CheckResult ReferenceRead::finish() {
  if (!active_)
    return {CheckStatus::Invalid, 0, "reference memory instruction was not prepared"};
  auto result = error_;
  if (result && next_ != accesses_.size())
    result = {CheckStatus::Invalid, 0, "reference did not consume every validated load access"};
  accesses_.clear();
  next_ = 0;
  active_ = false;
  return result;
}

void ReferenceMemoryView::begin_frame(uint64_t cycle) {
  current_cycle_ = cycle;
  if (cycle >= delay_cycles)
    frames_.erase(frames_.begin(), frames_.upper_bound(cycle - delay_cycles));
}

ReferenceMemoryView::Frame *ReferenceMemoryView::frame_for(uint64_t cycle) {
  if (cycle > current_cycle_ || current_cycle_ - cycle >= delay_cycles)
    return nullptr;
  return &frames_[cycle];
}

void ReferenceMemoryView::remember_write(uint64_t cycle, uint64_t address, uint8_t previous) {
  if (auto *frame = frame_for(cycle))
    frame->previous_bytes.try_emplace(address, previous);
}

void ReferenceMemoryView::remember_store(uint64_t cycle, uint64_t store_uid, const MemoryStore &store) {
  if (auto *frame = frame_for(cycle))
    frame->published_stores.push_back({store_uid, store});
}

std::optional<uint8_t> ReferenceMemoryView::previous_byte(uint64_t address) const {
  for (const auto &entry : frames_) {
    const auto &bytes = entry.second.previous_bytes;
    auto previous = bytes.find(address);
    if (previous != bytes.end())
      return previous->second;
  }
  return std::nullopt;
}

const ReferenceMemoryView::PublishedStore *ReferenceMemoryView::preceding_store(
    unsigned hart, uint64_t before_po, uint64_t address) const {
  const PublishedStore *latest = nullptr;
  for (const auto &entry : frames_) {
    for (const auto &published : entry.second.published_stores) {
      const auto &store = published.store;
      if (store.writer.hart != hart || store.po >= before_po || address < store.address ||
          (latest && store.po <= latest->store.po))
        continue;
      const auto offset = address - store.address;
      if (offset < store.mask.size() && store.mask[offset])
        latest = &published;
    }
  }
  return latest;
}
} // namespace rvwmo
