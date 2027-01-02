// SPDX-License-Identifier: BSD-3-Clause

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

#include "classifier/extract_plan.h"

namespace {

using bess::classifier::BoundsPolicy;
using bess::classifier::ConstBytes;
using bess::classifier::ExtractKernel;
using bess::classifier::ExtractPlan;
using bess::classifier::MutableBytes;
using bess::classifier::RuntimeClassifierSchema;
using bess::classifier::RuntimeKeyField;
using bess::classifier::SourceKind;
using bess::classifier::SourceView;

std::byte Byte(unsigned value) {
  return static_cast<std::byte>(value);
}

ConstBytes Source(const SourceView &source, SourceKind kind) {
  return kind == SourceKind::kPacket ? source.packet : source.metadata;
}

bool Fits(size_t offset, size_t size, size_t limit) {
  return offset <= limit && size <= limit - offset;
}

bool ReferenceExtract(const RuntimeClassifierSchema &schema,
                      const SourceView &source, MutableBytes key) {
  if (key.size() < schema.key_size) {
    return false;
  }
  for (const auto &field : schema.key_fields) {
    ConstBytes bytes = Source(source, field.source);
    if (schema.bounds == bess::classifier::BoundsPolicy::kCheck &&
        !Fits(field.source_offset, field.size, bytes.size())) {
      return false;
    }
    if (!Fits(field.key_offset, field.size, key.size())) {
      return false;
    }
    std::memcpy(key.data() + field.key_offset,
                bytes.data() + field.source_offset, field.size);
  }
  return true;
}

TEST(ExtractPlanTest, CopiesPacketAndMetadataFieldsExactly) {
  RuntimeClassifierSchema schema{
      .key_size = 9,
      .key_fields = {{SourceKind::kMetadata, 2, 0, 4},
                     {SourceKind::kPacket, 1, 4, 3},
                     {SourceKind::kPacket, 4, 7, 2}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);
  const ExtractPlan &plan = *compiled;
  EXPECT_EQ(ExtractKernel::kTwoOp, plan.kernel());

  const std::array<std::byte, 6> packet =
      {Byte(0), Byte(1), Byte(2), Byte(3), Byte(4), Byte(5)};
  const std::array<std::byte, 7> metadata =
      {Byte(10), Byte(11), Byte(12), Byte(13), Byte(14), Byte(15), Byte(16)};
  const SourceView source{packet, metadata};
  std::array<std::byte, 9> expected{};
  std::array<std::byte, 9> key{};
  ASSERT_TRUE(ReferenceExtract(schema, source, MutableBytes(expected)));
  ASSERT_TRUE(plan.Execute(source, MutableBytes(key)));
  EXPECT_EQ(expected, key);
}

TEST(ExtractPlanTest, CoalescesAdjacentFieldsAndUsesSingleKernel) {
  RuntimeClassifierSchema schema{
      .key_size = 6,
      .key_fields = {{SourceKind::kPacket, 0, 0, 2},
                     {SourceKind::kPacket, 2, 2, 4}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);
  EXPECT_EQ(1u, compiled->ops().size());
  EXPECT_EQ(ExtractKernel::kSinglePacket, compiled->kernel());
}

TEST(ExtractPlanTest, TwoOpKernelCopiesMixedFields) {
  RuntimeClassifierSchema schema{
      .key_size = 6,
      .key_fields = {{SourceKind::kPacket, 1, 0, 4},
                     {SourceKind::kMetadata, 2, 4, 2}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);
  ASSERT_EQ(2u, compiled->ops().size());
  EXPECT_EQ(ExtractKernel::kTwoOp, compiled->kernel());

  const std::array<std::byte, 6> packet =
      {Byte(0), Byte(1), Byte(2), Byte(3), Byte(4), Byte(5)};
  const std::array<std::byte, 4> metadata =
      {Byte(10), Byte(11), Byte(12), Byte(13)};
  const std::array<SourceView, 1> sources = {SourceView{packet, metadata}};
  std::array<std::byte, 6> key{};

  ASSERT_EQ(1ull, compiled->ExecuteBatch(sources, MutableBytes(key), 6));
  EXPECT_EQ(Byte(1), key[0]);
  EXPECT_EQ(Byte(2), key[1]);
  EXPECT_EQ(Byte(3), key[2]);
  EXPECT_EQ(Byte(4), key[3]);
  EXPECT_EQ(Byte(12), key[4]);
  EXPECT_EQ(Byte(13), key[5]);
}

TEST(ExtractPlanTest, BatchStrideIsExplicitAndNoAllocationOccurs) {
  RuntimeClassifierSchema schema{
      .key_size = 3,
      .key_fields = {{SourceKind::kPacket, 0, 0, 3}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);

  const std::array<std::byte, 3> first = {Byte(1), Byte(2), Byte(3)};
  const std::array<std::byte, 3> second = {Byte(4), Byte(5), Byte(6)};
  const std::array<SourceView, 2> sources = {
      SourceView{first, {}}, SourceView{second, {}}};
  std::array<std::byte, 10> output{};

  EXPECT_EQ(0x3ull, compiled->ExecuteBatch(sources, MutableBytes(output), 5));
  EXPECT_EQ(Byte(1), output[0]);
  EXPECT_EQ(Byte(2), output[1]);
  EXPECT_EQ(Byte(3), output[2]);
  EXPECT_EQ(Byte(4), output[5]);
  EXPECT_EQ(Byte(5), output[6]);
  EXPECT_EQ(Byte(6), output[7]);
}

TEST(ExtractPlanTest, ExactBoundaryFieldsDoNotOverRead) {
  RuntimeClassifierSchema schema{
      .key_size = 11,
      .key_fields = {{SourceKind::kPacket, 0, 0, 1},
                     {SourceKind::kPacket, 1, 1, 3},
                     {SourceKind::kPacket, 4, 4, 7}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);

  const std::array<std::byte, 11> packet = {
      Byte(0), Byte(1), Byte(2), Byte(3), Byte(4), Byte(5),
      Byte(6), Byte(7), Byte(8), Byte(9), Byte(10)};
  std::array<std::byte, 11> key{};
  ASSERT_TRUE(compiled->Execute(SourceView{packet, {}}, MutableBytes(key)));
  EXPECT_EQ(packet, key);

  const std::array<std::byte, 10> short_packet{};
  EXPECT_FALSE(
      compiled->Execute(SourceView{short_packet, {}}, MutableBytes(key)));
}

TEST(ExtractPlanTest, ExactWidthFieldsEndAtTheSourceBoundary) {
  const auto check_width = [](size_t width) {
    RuntimeClassifierSchema schema{
        .key_size = width,
        .key_fields = {{SourceKind::kPacket, 0, 0, width}},
    };
    auto compiled = ExtractPlan::Compile(schema);
    EXPECT_TRUE(compiled);
    if (!compiled) {
      return;
    }

    std::vector<std::byte> packet(width);
    std::vector<std::byte> key(width);
    for (size_t i = 0; i < width; i++) {
      packet[i] = Byte(static_cast<unsigned>(i + 1));
    }
    EXPECT_TRUE(compiled->Execute(
        SourceView{ConstBytes(packet), {}}, MutableBytes(key)));
    EXPECT_EQ(packet, key);
  };

  check_width(1);
  check_width(3);
  check_width(7);
}

TEST(ExtractPlanTest, NormalizationMaskApplied) {
  // Single 4-byte packet field with mask {0xFF, 0x00, 0xFF, 0x0F}.
  // Source bytes 0xAB, 0xCD, 0xEF, 0x12 → masked: 0xAB, 0x00, 0xEF, 0x02.
  RuntimeClassifierSchema schema{
      .key_size = 4,
      .key_fields = {{SourceKind::kPacket, 0, 0, 4,
                      bess::classifier::Normalization{
                          {Byte(0xFF), Byte(0x00), Byte(0xFF), Byte(0x0F)}}}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);

  const std::array<std::byte, 4> packet = {Byte(0xAB), Byte(0xCD), Byte(0xEF),
                                           Byte(0x12)};
  std::array<std::byte, 4> key{};
  ASSERT_TRUE(compiled->Execute(SourceView{packet, {}}, MutableBytes(key)));

  EXPECT_EQ(Byte(0xAB), key[0]);
  EXPECT_EQ(Byte(0x00), key[1]);
  EXPECT_EQ(Byte(0xEF), key[2]);
  EXPECT_EQ(Byte(0x02), key[3]);

  // Coalescing must NOT merge masked ops into single kernel.
  EXPECT_EQ(1u, compiled->ops().size());
  EXPECT_EQ(ExtractKernel::kSinglePacket, compiled->kernel());

  // Also verify via ExecuteBatch.
  std::array<std::byte, 4> batch_out{};
  const std::array<SourceView, 1> views = {SourceView{packet, {}}};
  EXPECT_EQ(0x1ull, compiled->ExecuteBatch(views, MutableBytes(batch_out), 4));
  EXPECT_EQ(key, batch_out);
}

TEST(ExtractPlanTest, MaskedExactWidthsStayInBounds) {
  for (size_t width : {1u, 2u, 4u, 8u}) {
    RuntimeClassifierSchema schema;
    schema.key_size = width;

    std::vector<std::byte> packet(width);
    std::vector<std::byte> expected(width);
    std::vector<std::byte> output(width);
    RuntimeKeyField field{SourceKind::kPacket, 0, 0, width};
    field.normalization.mask.resize(width);
    for (size_t i = 0; i < width; i++) {
      packet[i] = Byte(0xA0u + static_cast<unsigned>(i));
      field.normalization.mask[i] =
          Byte(0xF0u | static_cast<unsigned>(i));
      expected[i] = packet[i] & field.normalization.mask[i];
    }
    schema.key_fields.push_back(std::move(field));

    auto compiled = ExtractPlan::Compile(schema);
    ASSERT_TRUE(compiled) << "width=" << width;

    const std::array<SourceView, 1> sources = {
        SourceView{ConstBytes(packet), {}}};
    EXPECT_EQ(1ull, compiled->ExecuteBatch(sources, MutableBytes(output),
                                            width))
        << "width=" << width;
    EXPECT_EQ(expected, output) << "width=" << width;
  }
}

TEST(ExtractPlanTest, AllOnesMaskEqualsNoMask) {
  // All-ones normalization preserves the extracted bytes. Explicit masks
  // remain normalization operations, so this test checks semantics rather
  // than coalescing.
  RuntimeClassifierSchema schema_masked{
      .key_size = 3,
      .key_fields = {{SourceKind::kPacket, 0, 0, 3,
                      bess::classifier::Normalization{
                          {Byte(0xFF), Byte(0xFF), Byte(0xFF)}}}},
  };
  RuntimeClassifierSchema schema_plain{
      .key_size = 3,
      .key_fields = {{SourceKind::kPacket, 0, 0, 3}},
  };

  auto masked = ExtractPlan::Compile(schema_masked);
  auto plain = ExtractPlan::Compile(schema_plain);
  ASSERT_TRUE(masked);
  ASSERT_TRUE(plain);

  const std::array<std::byte, 3> packet = {Byte(0xDE), Byte(0xAD), Byte(0xBE)};
  std::array<std::byte, 3> key_masked{};
  std::array<std::byte, 3> key_plain{};

  ASSERT_TRUE(masked->Execute(SourceView{packet, {}}, MutableBytes(key_masked)));
  ASSERT_TRUE(plain->Execute(SourceView{packet, {}}, MutableBytes(key_plain)));
  EXPECT_EQ(key_plain, key_masked);
}

TEST(ExtractPlanTest, PerPacketBoundsFailureInExecuteBatch) {
  RuntimeClassifierSchema schema{
      .key_size = 4,
      .bounds = BoundsPolicy::kCheck,
      .key_fields = {{SourceKind::kPacket, 0, 0, 4}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);

  const std::array<std::byte, 4> good_packet = {Byte(1), Byte(2), Byte(3), Byte(4)};
  const std::array<std::byte, 2> short_packet = {Byte(5), Byte(6)};
  const std::array<std::byte, 4> another_good = {Byte(7), Byte(8), Byte(9), Byte(10)};

  const std::array<SourceView, 3> sources = {
      SourceView{good_packet, {}},
      SourceView{short_packet, {}},
      SourceView{another_good, {}},
  };
  std::array<std::byte, 3 * 4> output{};

  // Packet 0 is valid (bit 0), packet 1 truncated (bit 1 clear), packet 2 valid (bit 2)
  // Expected mask: 0b101 = 5
  const uint64_t valid_mask = compiled->ExecuteBatch(sources, MutableBytes(output), 4);
  EXPECT_EQ(0x5ull, valid_mask);

  // Packet 0 output correct
  EXPECT_EQ(Byte(1), output[0]);
  EXPECT_EQ(Byte(2), output[1]);
  EXPECT_EQ(Byte(3), output[2]);
  EXPECT_EQ(Byte(4), output[3]);

  // Packet 2 output correct
  EXPECT_EQ(Byte(7), output[8]);
  EXPECT_EQ(Byte(8), output[9]);
  EXPECT_EQ(Byte(9), output[10]);
  EXPECT_EQ(Byte(10), output[11]);
}

TEST(ExtractPlanTest, GappedLayoutLeavesGapBytesUntouched) {
  // The general schema permits gaps between key fields. Extraction writes
  // only the covered bytes; full-key initialization is the caller's job
  // (ExactMatch zero-fills its batch scratch for this reason).
  RuntimeClassifierSchema schema{
      .key_size = 8,
      .bounds = BoundsPolicy::kCheck,
      .key_fields = {{SourceKind::kPacket, 0, 0, 2},
                     {SourceKind::kPacket, 10, 6, 2}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);

  const std::array<std::byte, 12> packet = {Byte(1), Byte(2), Byte(3), Byte(4),
                                            Byte(5), Byte(6), Byte(7), Byte(8),
                                            Byte(9), Byte(10), Byte(11),
                                            Byte(12)};
  const std::array<SourceView, 1> sources = {SourceView{packet, {}}};
  // Pre-fill with a marker: gap bytes [2,6) must survive extraction.
  std::array<std::byte, 8> output;
  output.fill(Byte(0xA5));

  EXPECT_EQ(0x1ull, compiled->ExecuteBatch(sources, MutableBytes(output), 8));
  EXPECT_EQ(Byte(1), output[0]);
  EXPECT_EQ(Byte(2), output[1]);
  for (size_t i = 2; i < 6; i++) {
    EXPECT_EQ(Byte(0xA5), output[i]) << "gap byte " << i;
  }
  EXPECT_EQ(Byte(11), output[6]);
  EXPECT_EQ(Byte(12), output[7]);
}

TEST(ExtractPlanTest, FullyCoversKeyDenseLayouts) {
  // Dense layouts (single or multi-op, masked or not) tile [0, key_size).
  const auto expect_covered = [](RuntimeClassifierSchema schema) {
    auto compiled = ExtractPlan::Compile(schema);
    ASSERT_TRUE(compiled);
    EXPECT_TRUE(compiled->fully_covers_key());
  };
  expect_covered(RuntimeClassifierSchema{
      .key_size = 4,
      .key_fields = {{SourceKind::kPacket, 0, 0, 4}}});
  expect_covered(RuntimeClassifierSchema{
      .key_size = 8,
      .key_fields = {{SourceKind::kPacket, 26, 0, 4},
                     {SourceKind::kPacket, 30, 4, 4}}});
  expect_covered(RuntimeClassifierSchema{
      .key_size = 8,
      .key_fields = {{SourceKind::kPacket, 26, 0, 4,
                      bess::classifier::Normalization{
                          {Byte(0xFF), Byte(0x00), Byte(0xFF), Byte(0x0F)}}},
                     {SourceKind::kMetadata, 16, 4, 4}}});
}

TEST(ExtractPlanTest, FullyCoversKeyRejectsGapsAndSlack) {
  const auto expect_gapped = [](RuntimeClassifierSchema schema) {
    auto compiled = ExtractPlan::Compile(schema);
    ASSERT_TRUE(compiled);
    EXPECT_FALSE(compiled->fully_covers_key());
  };
  // Interior gap between fields.
  expect_gapped(RuntimeClassifierSchema{
      .key_size = 8,
      .key_fields = {{SourceKind::kPacket, 0, 0, 2},
                     {SourceKind::kPacket, 10, 6, 2}}});
  // Trailing slack past the last field.
  expect_gapped(RuntimeClassifierSchema{
      .key_size = 8,
      .key_fields = {{SourceKind::kPacket, 0, 0, 4}}});
}

TEST(ExtractPlanTest, FailedExtractionWritesNothing) {
  // One required-bytes check per source runs before any copy: a short
  // source fails without partial writes, so the caller's invalid-row zero
  // sees pristine scratch.
  RuntimeClassifierSchema schema{
      .key_size = 8,
      .key_fields = {{SourceKind::kPacket, 0, 0, 4},
                     {SourceKind::kPacket, 10, 4, 4}},
  };
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);
  ASSERT_TRUE(compiled->fully_covers_key());

  const std::array<std::byte, 6> short_packet = {
      Byte(1), Byte(2), Byte(3), Byte(4), Byte(5), Byte(6)};
  const std::array<SourceView, 1> sources = {SourceView{short_packet, {}}};
  std::array<std::byte, 8> output;
  output.fill(Byte(0xA5));
  EXPECT_EQ(0u, compiled->ExecuteBatch(sources, MutableBytes(output), 8));
  for (size_t i = 0; i < 8; i++) {
    EXPECT_EQ(Byte(0xA5), output[i]) << "byte " << i;
  }
}

constexpr size_t kSingleOpSourceBytes = 64;

// One single-op plan run over a batch: every row must equal the per-source
// generic path (Execute) and a plain memcpy+mask reference, bytes outside
// the op stay untouched, and a row one byte short of the field fails without
// a write.
void CheckSingleOpKernel(SourceKind kind, size_t width, bool masked,
                         size_t source_offset, size_t key_offset) {
  SCOPED_TRACE("kind=" + std::to_string(static_cast<int>(kind)) +
               " width=" + std::to_string(width) +
               " masked=" + std::to_string(static_cast<int>(masked)) +
               " source_offset=" + std::to_string(source_offset) +
               " key_offset=" + std::to_string(key_offset));
  constexpr size_t kSourceBytes = kSingleOpSourceBytes;
  constexpr size_t kRows = 5;
  constexpr size_t kShortRow = 3;
  RuntimeClassifierSchema schema;
  schema.key_size = key_offset + width;
  schema.bounds = BoundsPolicy::kCheck;
  RuntimeKeyField field{kind, source_offset, key_offset, width};
  if (masked) {
    for (size_t i = 0; i < width; i++) {
      field.normalization.mask.push_back(
          Byte((0x5Au ^ static_cast<unsigned>(i * 7)) & 0xFFu));
    }
  }
  schema.key_fields.push_back(field);
  auto compiled = ExtractPlan::Compile(schema);
  ASSERT_TRUE(compiled);
  EXPECT_EQ(kind == SourceKind::kPacket ? ExtractKernel::kSinglePacket
                                        : ExtractKernel::kSingleMetadata,
            compiled->kernel());

  std::array<std::array<std::byte, kSourceBytes>, kRows> bytes;
  std::array<SourceView, kRows> sources;
  for (size_t r = 0; r < kRows; r++) {
    for (size_t i = 0; i < kSourceBytes; i++) {
      bytes[r][i] =
          Byte(static_cast<unsigned>((r * 31) + (i * 13) + 1) & 0xFFu);
    }
    const size_t size =
        r == kShortRow ? source_offset + width - 1 : kSourceBytes;
    const ConstBytes span(bytes[r].data(), size);
    sources[r] = kind == SourceKind::kPacket ? SourceView{span, {}}
                                             : SourceView{{}, span};
  }

  const size_t stride = schema.key_size + 5;
  std::vector<std::byte> rows(kRows * stride, Byte(0xA5));
  const uint64_t valid =
      compiled->ExecuteBatch(sources, MutableBytes(rows), stride);
  EXPECT_EQ(((uint64_t{1} << kRows) - 1) & ~(uint64_t{1} << kShortRow), valid);
  for (size_t r = 0; r < kRows; r++) {
    std::vector<std::byte> generic(stride, Byte(0xA5));
    std::vector<std::byte> reference(stride, Byte(0xA5));
    const bool ok = compiled->Execute(
        sources[r], MutableBytes(generic).first(schema.key_size));
    EXPECT_EQ(r != kShortRow, ok) << "row " << r;
    if (ok) {
      ASSERT_TRUE(ReferenceExtract(
          schema, sources[r], MutableBytes(reference).first(schema.key_size)));
      for (size_t i = 0; i < field.normalization.mask.size(); i++) {
        reference[key_offset + i] &= field.normalization.mask[i];
      }
    }
    const auto row =
        std::span<const std::byte>(rows).subspan(r * stride, stride);
    EXPECT_TRUE(std::equal(row.begin(), row.end(), generic.begin()))
        << "row " << r;
    EXPECT_TRUE(std::equal(row.begin(), row.end(), reference.begin()))
        << "row " << r;
  }
}

// A single-op plan runs a kernel Compile picks by source, width and mask:
// widths 1, 2, 4, 8, 16 and 32 are compile-time constants, any other width
// takes the runtime-width instantiation. The field sits at the source's
// start, then ends at its last byte.
TEST(ExtractPlanTest, SingleOpKernelsMatchTheGenericPath) {
  constexpr size_t kSourceBytes = kSingleOpSourceBytes;
  for (SourceKind kind : {SourceKind::kPacket, SourceKind::kMetadata}) {
    for (size_t width : {1u, 2u, 3u, 4u, 7u, 8u, 16u, 24u, 32u, 40u}) {
      for (bool masked : {false, true}) {
        for (size_t source_offset : {size_t{0}, kSourceBytes - width}) {
          for (size_t key_offset : {size_t{0}, size_t{3}}) {
            CheckSingleOpKernel(kind, width, masked, source_offset, key_offset);
          }
        }
      }
    }
  }
}

// The plan of three or more ops copies field by field over the batch: every
// width, masked and not, from both sources, with too-short rows among the
// others, gives what a row-by-row copy gives.
TEST(ExtractPlanTest, ManyOpPlansMatchTheReferenceRowByRow) {
  // Gaps between the source fields keep the plan from joining them.
  RuntimeClassifierSchema schema{
      .key_size = 68,
      .key_fields = {{SourceKind::kPacket, 1, 0, 1},
                     {SourceKind::kMetadata, 3, 1, 2},
                     {SourceKind::kPacket, 5, 3, 4},
                     {SourceKind::kMetadata, 7, 7, 8},
                     {SourceKind::kPacket, 11, 15, 16},
                     {SourceKind::kMetadata, 17, 31, 32},
                     {SourceKind::kPacket, 30, 63, 5}}};
  for (const bool masked : {false, true}) {
    if (masked) {
      // A mask of its own for each field.
      for (size_t f = 0; f < schema.key_fields.size(); f++) {
        auto &field = schema.key_fields[f];
        field.normalization.mask.assign(field.size, Byte(0x35 + 0x1d * f));
      }
    }
    auto compiled = ExtractPlan::Compile(schema);
    ASSERT_TRUE(compiled);
    ASSERT_EQ(ExtractKernel::kGeneric, compiled->kernel());
    constexpr size_t kRows = 32;
    constexpr size_t kStride = 72;
    std::array<std::array<std::byte, 64>, kRows> packets;
    std::array<std::array<std::byte, 64>, kRows> metadata;
    std::vector<SourceView> sources;
    for (size_t i = 0; i < kRows; i++) {
      for (size_t b = 0; b < 64; b++) {
        packets[i][b] = Byte((i * 37 + b * 5 + 1) & 0xff);
        metadata[i][b] = Byte((i * 11 + b * 7 + 2) & 0xff);
      }
      // Every fifth packet is one byte too short, every seventh row's
      // metadata.
      sources.push_back(SourceView{ConstBytes(packets[i]).first(i % 5 == 4 ? 34 : 35),
                                   ConstBytes(metadata[i]).first(i % 7 == 6 ? 48 : 49)});
    }
    std::vector<std::byte> keys(kRows * kStride, Byte(0xEE));
    std::vector<std::byte> want = keys;
    uint64_t want_valid = 0;
    for (size_t i = 0; i < kRows; i++) {
      if (i % 5 == 4 || i % 7 == 6) {
        continue;
      }
      const MutableBytes key = MutableBytes(want).subspan(i * kStride, schema.key_size);
      ASSERT_TRUE(ReferenceExtract(schema, sources[i], key));
      for (const auto &field : schema.key_fields) {
        for (size_t b = 0; b < field.normalization.mask.size(); b++) {
          key[field.key_offset + b] &= field.normalization.mask[b];
        }
      }
      want_valid |= uint64_t{1} << i;
    }
    EXPECT_EQ(want_valid, compiled->ExecuteBatch(sources, MutableBytes(keys), kStride));
    EXPECT_EQ(want, keys) << "masked " << masked;
  }
}

// Compile keeps the single-op kernels for single-op plans: two ops that do
// not coalesce take the two-op kernel, three the generic one.
TEST(ExtractPlanTest, MultiOpPlansDoNotTakeASingleOpKernel) {
  auto two = ExtractPlan::Compile(
      RuntimeClassifierSchema{.key_size = 6,
                              .key_fields = {{SourceKind::kPacket, 0, 0, 4},
                                             {SourceKind::kPacket, 10, 4, 2}}});
  ASSERT_TRUE(two);
  EXPECT_EQ(ExtractKernel::kTwoOp, two->kernel());
  auto three = ExtractPlan::Compile(RuntimeClassifierSchema{
      .key_size = 7,
      .key_fields = {{SourceKind::kPacket, 0, 0, 4},
                     {SourceKind::kPacket, 10, 4, 2},
                     {SourceKind::kMetadata, 0, 6, 1}}});
  ASSERT_TRUE(three);
  EXPECT_EQ(ExtractKernel::kGeneric, three->kernel());
}

}  // namespace
