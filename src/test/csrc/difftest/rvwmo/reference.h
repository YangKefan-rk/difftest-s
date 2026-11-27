#ifndef DIFFTEST_RVWMO_REFERENCE_H
#define DIFFTEST_RVWMO_REFERENCE_H
#include "event.h"
#include "memory.h"
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace rvwmo {

struct ReferenceAccess {
  uint64_t address = 0;
  std::vector<uint8_t> bytes;
};

// Per-instruction bridge. Begin only after independently validating the load.
// Returning true on a malformed request prevents silent private-RAM fallback;
// finish() reports the mismatch before the reference result can be accepted.
class ReferenceRead {
public:
  CheckResult begin(std::vector<ReferenceAccess> accesses);
  CheckResult finish();
  static bool read(void *context, uint64_t address, size_t size, uint8_t *bytes);

private:
  std::vector<ReferenceAccess> accesses_;
  size_t next_ = 0;
  bool active_ = false;
  CheckResult error_;
};

// Physical fetch and translation use the memory view from four source cycles
// earlier. Data loads continue to use their individually timed snapshots.
class ReferenceMemoryView {
public:
  struct PublishedStore {
    uint64_t store_uid;
    MemoryStore store;
  };

  void begin_frame(uint64_t cycle);
  void remember_write(uint64_t cycle, uint64_t address, uint8_t previous);
  void remember_store(uint64_t cycle, uint64_t store_uid, const MemoryStore &store);
  std::optional<uint8_t> previous_byte(uint64_t address) const;
  const PublishedStore *preceding_store(unsigned hart, uint64_t before_po, uint64_t address) const;

private:
  struct Frame {
    std::map<uint64_t, uint8_t> previous_bytes;
    std::vector<PublishedStore> published_stores;
  };

  static constexpr uint64_t delay_cycles = 4;
  uint64_t current_cycle_ = 0;
  std::map<uint64_t, Frame> frames_;

  Frame *frame_for(uint64_t cycle);
};
} // namespace rvwmo
#endif
