#include "flutter/shell/common/shorebird/snapshots_data_handle.h"

#include <algorithm>
#include <cstdint>
#include <cstring>

#include "third_party/dart/runtime/include/dart_native_api.h"

namespace flutter {

// The size of the snapshot data is the sum of the sizes of the blobs.
size_t SnapshotsDataHandle::FullSize() const {
  size_t size = 0;
  for (const auto& blob : blobs_) {
    size += blob->GetSize();
  }
  return size;
}

// The offset into the snapshots data blobs as though they were a single
// contiguous buffer.
size_t SnapshotsDataHandle::AbsoluteOffsetForIndex(BlobsIndex index) {
  if (index.blob >= blobs_.size()) {
    FML_LOG(WARNING) << "Blob index " << index.blob
                     << " is larger than the number of blobs (" << blobs_.size()
                     << "). Returning full size (" << FullSize() << ")";
    return FullSize();
  }
  if (index.offset > blobs_[index.blob]->GetSize()) {
    FML_LOG(WARNING) << "Offset for blob " << index.blob << " (" << index.offset
                     << ") is larger than the blob size ("
                     << blobs_[index.blob]->GetSize()
                     << "). Returning index start of next blob";
    return AbsoluteOffsetForIndex({index.blob + 1, 0});
  }
  size_t offset = 0;
  for (size_t i = 0; i < index.blob; i++) {
    offset += blobs_[i]->GetSize();
  }
  offset += index.offset;
  return offset;
}

BlobsIndex SnapshotsDataHandle::IndexForAbsoluteOffset(int64_t offset,
                                                       BlobsIndex start_index) {
  if (blobs_.empty()) {
    return {0, 0};
  }
  const size_t start_offset = AbsoluteOffsetForIndex(start_index);
  const size_t full_size = FullSize();
  size_t dest_offset = 0;
  if (offset < 0) {
    const uint64_t abs_offset = static_cast<uint64_t>(-(offset + 1)) + 1;
    if (abs_offset > start_offset) {
      FML_LOG(WARNING)
          << "Offset is before the beginning of SnapshotsData. Returning 0, 0";
      return {0, 0};
    }
    dest_offset = start_offset - static_cast<size_t>(abs_offset);
  } else {
    const uint64_t pos_offset = static_cast<uint64_t>(offset);
    if (start_offset >= full_size || pos_offset >= full_size - start_offset) {
      FML_LOG(WARNING) << "Target offset is past the end of SnapshotsData ("
                       << start_offset << " + " << pos_offset
                       << ", blobs size:" << full_size
                       << "). Returning last blob index and offset";
      return {blobs_.size(), blobs_.back()->GetSize()};
    }
    dest_offset = start_offset + static_cast<size_t>(pos_offset);
  }

  BlobsIndex index = {0, 0};
  for (const auto& blob : blobs_) {
    if (dest_offset < blob->GetSize()) {
      // The remaining offset is within this blob.
      index.offset = dest_offset;
      break;
    }

    index.blob++;
    dest_offset -= blob->GetSize();
  }
  return index;
}

std::unique_ptr<SnapshotsDataHandle> SnapshotsDataHandle::createForSnapshots(
    const DartSnapshot& base_snapshot) {
  const intptr_t data_size =
      Dart_SnapshotDataSize(base_snapshot.GetDataMapping());
  const intptr_t instructions_size =
      Dart_SnapshotInstrSize(base_snapshot.GetInstructionsMapping());
  if (data_size <= 0 || instructions_size <= 0) {
    FML_LOG(ERROR) << "Invalid snapshot sizes: data=" << data_size
                   << " instructions=" << instructions_size;
    return nullptr;
  }
  return createForSnapshots(base_snapshot, static_cast<size_t>(data_size),
                            static_cast<size_t>(instructions_size));
}

std::unique_ptr<SnapshotsDataHandle> SnapshotsDataHandle::createForSnapshots(
    const DartSnapshot& base_snapshot,
    size_t data_size,
    size_t instructions_size) {
  // Order and count must match HandleDumpBlobs in
  // runtime/bin/analyze_snapshot.cc, which writes the data region then the
  // text region. One snapshot supplies both. The VM isolate's contents were
  // folded into the isolate group, so kVMDataSymbol and kIsolateDataSymbol are
  // now the same symbol and resolve to the same buffer. Taking a second
  // snapshot here appends every byte twice and misaligns this stream against
  // the host extraction the patch was generated from, with no error raised at
  // either end.
  //
  // The caller must pass a snapshot resolved through the VM path. That path is
  // patch-blind, and this stream has to be the unpatched base the diff was
  // computed against.
  auto data = std::make_unique<fml::NonOwnedMapping>(
      base_snapshot.GetDataMapping(), data_size);
  auto insns = std::make_unique<fml::NonOwnedMapping>(
      base_snapshot.GetInstructionsMapping(), instructions_size);

  // Per-blob observability for the base byte stream the updater is about to
  // patch against. Logged at every patch-apply attempt so customer syslogs
  // include the exact sizes the bipatch state machine sees, directly
  // comparable to the host's `aot_tools dump_blobs` extraction.
  FML_LOG(INFO) << "[shorebird] SnapshotsDataHandle blob sizes: data="
                << data->GetSize() << "b instructions=" << insns->GetSize()
                << "b total=" << (data->GetSize() + insns->GetSize()) << "b";

  std::vector<std::unique_ptr<fml::Mapping>> blobs;
  blobs.push_back(std::move(data));
  blobs.push_back(std::move(insns));
  return std::make_unique<SnapshotsDataHandle>(std::move(blobs));
}

uintptr_t SnapshotsDataHandle::Read(uint8_t* buffer, uintptr_t length) {
  uintptr_t bytes_read = 0;
  // Copy current blob from current offset and possibly into the next blob
  // until we have read length bytes.
  while (bytes_read < length) {
    if (current_index_.blob >= blobs_.size()) {
      // We have read all blobs.
      break;
    }
    const size_t blob_size = blobs_[current_index_.blob]->GetSize();
    if (current_index_.offset >= blob_size) {
      // We have read all bytes in this blob.
      current_index_.blob++;
      current_index_.offset = 0;
      continue;
    }
    const size_t remaining_blob_length = blob_size - current_index_.offset;
    const size_t bytes_to_read = std::min<size_t>(
        static_cast<size_t>(length - bytes_read), remaining_blob_length);
    memcpy(buffer + bytes_read,
           blobs_[current_index_.blob]->GetMapping() + current_index_.offset,
           bytes_to_read);
    bytes_read += bytes_to_read;
    current_index_.offset += bytes_to_read;
  }

  return bytes_read;
}

int64_t SnapshotsDataHandle::Seek(int64_t offset, int32_t whence) {
  BlobsIndex start_index;
  switch (whence) {
    case SEEK_CUR:
      start_index = current_index_;
      break;
    case SEEK_SET:
      start_index = {0, 0};
      break;
    case SEEK_END:
      start_index = blobs_.empty()
                        ? BlobsIndex{0, 0}
                        : BlobsIndex{blobs_.size(), blobs_.back()->GetSize()};
      break;
    default:
      FML_CHECK(false) << "Unrecognized whence value in Seek: " << whence;
  }
  current_index_ = IndexForAbsoluteOffset(offset, start_index);
  // Per POSIX/Rust io::Seek contract, return the new absolute position from
  // the start of the stream, not the offset within the current blob.
  return static_cast<int64_t>(AbsoluteOffsetForIndex(current_index_));
}

}  // namespace flutter
