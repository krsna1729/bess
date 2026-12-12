// SPDX-License-Identifier: BSD-3-Clause

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <vector>

#include <gtest/gtest.h>

#include "packet.h"
#include "packet_pool.h"
#include "pktbatch.h"
#include "utils/copy.h"

namespace {

TEST(PacketNativeLayoutTest, HandleAndPrivateAreaUseNativeMbuf) {
  static_assert(std::is_same<bess::PacketHandle, struct rte_mbuf *>::value,
                "PacketHandle must be the native rte_mbuf pointer");
  static_assert(sizeof(bess::PacketRef) == sizeof(void *),
                "PacketRef must stay pointer-sized");
  static_assert(std::is_trivially_copyable<bess::PacketRef>::value,
                "PacketRef must be trivially copyable");

  bess::PlainPacketPool pool(16);
  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(pkt, nullptr);

  EXPECT_EQ(rte_pktmbuf_priv_size(pool.pool()),
            static_cast<uint16_t>(sizeof(bess::BessPacketPrivate)));
  EXPECT_EQ(rte_pktmbuf_data_room_size(pool.pool()),
            RTE_PKTMBUF_HEADROOM + pool.data_room_size());

  bess::PacketRef ref(pkt);
  EXPECT_EQ(ref.metadata<uintptr_t>(),
            reinterpret_cast<uintptr_t>(rte_mbuf_to_priv(pkt)));
  EXPECT_EQ(ref.scratchpad<char *>(),
            static_cast<char *>(rte_mbuf_to_priv(pkt)) + SNBUF_METADATA);

  *ref.metadata<uint32_t *>() = 0x13579bdf;
  *ref.scratchpad<uint32_t *>() = 0xdeadbeef;
  EXPECT_EQ(*ref.metadata<uint32_t *>(), 0x13579bdfu);
  EXPECT_EQ(*ref.scratchpad<uint32_t *>(), 0xdeadbeefu);

  EXPECT_EQ(ref.headroom(), RTE_PKTMBUF_HEADROOM);
  EXPECT_EQ(ref.tailroom(), pool.data_room_size());
  EXPECT_EQ(ref.nb_segs(), 1);
  EXPECT_TRUE(ref.is_linear());
  EXPECT_TRUE(ref.is_simple());

  bess::PacketFree(pkt);
}

TEST(PacketRefTest, NativeDataOperationsUpdateMbufFields) {
  bess::PlainPacketPool pool(16);
  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(pkt, nullptr);

  bess::PacketRef ref(pkt);
  ASSERT_NE(ref.append(64), nullptr);
  EXPECT_EQ(ref.data_len(), 64);
  EXPECT_EQ(ref.total_len(), 64);

  ASSERT_NE(ref.prepend(16), nullptr);
  EXPECT_EQ(ref.headroom(), RTE_PKTMBUF_HEADROOM - 16);
  EXPECT_EQ(ref.data_len(), 80);
  EXPECT_EQ(ref.total_len(), 80);

  ASSERT_NE(ref.adj(8), nullptr);
  EXPECT_EQ(ref.data_len(), 72);
  EXPECT_EQ(ref.total_len(), 72);
  ref.trim(8);
  EXPECT_EQ(ref.data_len(), 64);
  EXPECT_EQ(ref.total_len(), 64);

  ref.set_data_len(3);
  ref.set_total_len(3);
  EXPECT_EQ(pkt->data_len, 3);
  EXPECT_EQ(pkt->pkt_len, 3u);

  ref.reset();
  EXPECT_EQ(ref.data_len(), 0);
  EXPECT_EQ(ref.total_len(), 0);
  EXPECT_EQ(ref.headroom(), RTE_PKTMBUF_HEADROOM);

  bess::PacketFree(pkt);
}

TEST(PacketRefTest, LargeSingleSegmentPreservesNativeRoomOperations) {
  bess::PlainPacketPool pool(4, -1, 9000);
  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(pkt, nullptr);

  bess::PacketRef ref(pkt);
  ASSERT_NE(ref.append(4096), nullptr);
  EXPECT_EQ(ref.tailroom(), 9000 - 4096);
  ASSERT_NE(ref.prepend(32), nullptr);
  EXPECT_EQ(ref.headroom(), RTE_PKTMBUF_HEADROOM - 32);
  EXPECT_EQ(ref.data_len(), 4096 + 32);
  EXPECT_EQ(ref.total_len(), 4096 + 32);
  ref.trim(32);
  EXPECT_EQ(ref.data_len(), 4096);
  EXPECT_EQ(ref.total_len(), 4096);
  EXPECT_EQ(ref.tailroom(), 9000 - 4096 + 32);

  bess::PacketFree(pkt);
}

TEST(PacketRefTest, MultiSegmentTraversalAndChainFree) {
  bess::PlainPacketPool pool(16);
  bess::PacketHandle first = pool.Alloc();
  bess::PacketHandle second = pool.Alloc();
  ASSERT_NE(first, nullptr);
  ASSERT_NE(second, nullptr);

  bess::PacketRef first_ref(first);
  bess::PacketRef second_ref(second);
  ASSERT_NE(first_ref.append(32), nullptr);
  ASSERT_NE(second_ref.append(16), nullptr);
  first_ref.set_next(second_ref);
  first_ref.set_nb_segs(2);
  first_ref.set_total_len(first_ref.data_len() + second_ref.data_len());

  EXPECT_EQ(first_ref.next().handle(), second);
  EXPECT_EQ(first_ref.next().next().handle(), nullptr);
  EXPECT_EQ(first_ref.nb_segs(), 2);
  EXPECT_EQ(first_ref.total_len(), 48);

  // rte_pktmbuf_free walks and returns the complete native chain.
  bess::PacketFree(first);
}

TEST(PacketPoolTest, AllocCopySupportsPcapSizedChains) {
  bess::PlainPacketPool pool(8);
  const size_t len = pool.data_room_size() + 64;
  std::vector<uint8_t> input(len);
  for (size_t i = 0; i < input.size(); i++) {
    input[i] = static_cast<uint8_t>(i);
  }

  bess::PacketHandle pkt = pool.AllocCopy(input.data(), input.size());
  ASSERT_NE(pkt, nullptr);
  EXPECT_EQ(pkt->nb_segs, 2);
  ASSERT_NE(pkt->next, nullptr);
  EXPECT_EQ(pkt->data_len, pool.data_room_size());
  EXPECT_EQ(pkt->next->data_len, 64);

  std::vector<uint8_t> actual(len);
  const void *read = rte_pktmbuf_read(pkt, 0, len, actual.data());
  ASSERT_NE(read, nullptr);
  EXPECT_EQ(std::memcmp(read, input.data(), len), 0);

  bess::PacketFree(pkt);
  EXPECT_EQ(pool.Size(), pool.Capacity());
}

TEST(PacketPoolTest, AllocCopyFailureReclaimsPartialChain) {
  bess::PlainPacketPool pool(2, -1, 64);
  std::vector<uint8_t> input(129, 0xa5);

  EXPECT_EQ(pool.AllocCopy(input.data(), input.size()), nullptr);
  EXPECT_EQ(pool.Size(), pool.Capacity());
}

TEST(PacketCopyTest, CopiesBytesWithoutBessPrivateMetadata) {
  bess::PlainPacketPool pool(16);
  bess::PacketHandle src = pool.Alloc();
  ASSERT_NE(src, nullptr);

  const char payload[] = "copy-me!";
  bess::PacketRef src_ref(src);
  ASSERT_NE(src_ref.append(sizeof(payload)), nullptr);
  bess::utils::Copy(src_ref.head_data(), payload, sizeof(payload));
  src_ref.metadata<uint32_t *>()[0] = 0xdeadbeef;

  bess::PacketHandle dup = bess::PacketCopy(src);
  ASSERT_NE(dup, nullptr);
  EXPECT_NE(dup, src);

  bess::PacketRef dup_ref(dup);
  EXPECT_EQ(dup_ref.total_len(), src_ref.total_len());
  EXPECT_EQ(std::memcmp(dup_ref.head_data(), src_ref.head_data(),
                        src_ref.total_len()),
            0);
  EXPECT_NE(dup_ref.metadata<uint32_t *>()[0], 0xdeadbeef);

  bess::PacketFree(dup);
  bess::PacketFree(src);
}

// Both explicit variants carry all metadata in an independent private area.
TEST(PacketCopyTest, CopyAndCloneWithMetadataCarryThePrivateBytes) {
  bess::PlainPacketPool pool(16);
  bess::PacketHandle src = pool.Alloc();
  ASSERT_NE(src, nullptr);
  bess::PacketRef src_ref(src);
  ASSERT_NE(src_ref.append(4), nullptr);
  std::array<uint8_t, SNBUF_METADATA> metadata;
  for (size_t i = 0; i < metadata.size(); i++) {
    metadata[i] = static_cast<uint8_t>(17 * i + 3);
  }
  std::copy(metadata.begin(), metadata.end(), src_ref.metadata<uint8_t *>());
  src_ref.scratchpad<uint32_t *>()[0] = 0x9abcdef0u;

  const auto check_metadata = [&](bess::PacketHandle duplicate) {
    ASSERT_NE(duplicate, nullptr);
    bess::PacketRef duplicate_ref(duplicate);
    EXPECT_TRUE(std::equal(metadata.begin(), metadata.end(),
                           duplicate_ref.metadata<uint8_t *>()));
    EXPECT_NE(src_ref.scratchpad<uint32_t *>()[0],
              duplicate_ref.scratchpad<uint32_t *>()[0])
        << "module-owned scratch must not propagate with metadata";
    duplicate_ref.metadata<uint8_t *>()[SNBUF_METADATA - 1] ^= 0xffu;
    EXPECT_TRUE(std::equal(metadata.begin(), metadata.end(),
                           src_ref.metadata<uint8_t *>()))
        << "changing a copy's metadata must not change the source";
    bess::PacketFree(duplicate);
  };
  check_metadata(bess::PacketCopyWithMetadata(src));
  check_metadata(bess::PacketCloneWithMetadata(src));

  bess::PacketFree(src);
}

TEST(PacketCopyTest, CopiesChainedBytesIntoIndependentSegments) {
  bess::PlainPacketPool pool(16);
  const size_t len = pool.data_room_size() + 64;
  std::vector<uint8_t> input(len);
  for (size_t i = 0; i < input.size(); i++) {
    input[i] = static_cast<uint8_t>(0xff - i);
  }

  bess::PacketHandle src = pool.AllocCopy(input.data(), input.size());
  ASSERT_NE(src, nullptr);
  bess::PacketRef(src).metadata<uint32_t *>()[0] = 0xdeadbeef;

  bess::PacketHandle dup = bess::PacketCopy(src);
  ASSERT_NE(dup, nullptr);
  EXPECT_EQ(dup->nb_segs, 2);
  EXPECT_EQ(dup->pkt_len, input.size());
  EXPECT_NE(dup, src);
  EXPECT_NE(dup->next, nullptr);
  EXPECT_NE(dup->buf_addr, src->buf_addr);
  EXPECT_NE(dup->next->buf_addr, src->next->buf_addr);

  std::vector<uint8_t> actual(len);
  const void *read = rte_pktmbuf_read(dup, 0, len, actual.data());
  ASSERT_NE(read, nullptr);
  EXPECT_EQ(std::memcmp(read, input.data(), len), 0);
  EXPECT_NE(bess::PacketRef(dup).metadata<uint32_t *>()[0], 0xdeadbeef);

  bess::PacketFree(dup);
  bess::PacketFree(src);
}

// A packet of `len` bytes (and `prepend` more in front, so less headroom)
// whose bytes, header fields, offload flags, dynamic fields and metadata all
// differ from a fresh mbuf's and from another seed's.
bess::PacketHandle MarkedPacket(bess::PacketPool *pool, size_t len,
                                uint8_t seed, uint16_t prepend = 0) {
  bess::PacketHandle pkt = pool->Alloc(len);
  if (pkt == nullptr) {
    return nullptr;
  }
  if (prepend != 0 && rte_pktmbuf_prepend(pkt, prepend) == nullptr) {
    bess::PacketFree(pkt);
    return nullptr;
  }
  bess::PacketRef ref(pkt);
  auto *bytes = ref.head_data<uint8_t *>();
  for (size_t i = 0; i < ref.total_len(); i++) {
    bytes[i] = static_cast<uint8_t>(seed + 7 * i);
  }
  pkt->port = seed;
  pkt->vlan_tci = static_cast<uint16_t>(0x100 + seed);
  pkt->vlan_tci_outer = static_cast<uint16_t>(0x200 + seed);
  pkt->tx_offload = UINT64_C(0x0123456789ab0000) + seed;
  std::memset(&pkt->hash, seed + 1, sizeof(pkt->hash));
  pkt->packet_type = RTE_PTYPE_L2_ETHER | RTE_PTYPE_L3_IPV4 | RTE_PTYPE_L4_UDP;
  pkt->ol_flags |= RTE_MBUF_F_RX_RSS_HASH | RTE_MBUF_F_RX_VLAN;
  std::memset(pkt->dynfield1, seed + 2, sizeof(pkt->dynfield1));
  auto *metadata = ref.metadata<uint8_t *>();
  for (size_t i = 0; i < SNBUF_METADATA; i++) {
    metadata[i] = static_cast<uint8_t>(seed ^ i);
  }
  return pkt;
}

std::vector<uint8_t> AllBytes(bess::PacketHandle pkt) {
  std::vector<uint8_t> out(pkt->pkt_len);
  const void *read = rte_pktmbuf_read(pkt, 0, pkt->pkt_len, out.data());
  if (!out.empty() && read != nullptr && read != out.data()) {
    std::memcpy(out.data(), read, out.size());
  }
  return out;
}

// `copy` is `expected` (PacketCopyWithMetadata's copy of `src`) in every
// field a consumer sees, and changing it leaves `src` as it was.
void ExpectSameCopy(bess::PacketHandle expected, bess::PacketHandle copy,
                    bess::PacketHandle src) {
  ASSERT_NE(expected, nullptr);
  ASSERT_NE(copy, nullptr);
  EXPECT_EQ(copy->pool, expected->pool);
  EXPECT_EQ(copy->nb_segs, expected->nb_segs);
  EXPECT_EQ(copy->pkt_len, expected->pkt_len);
  EXPECT_EQ(copy->data_off, expected->data_off);
  for (bess::PacketHandle c = copy, e = expected; c != nullptr && e != nullptr;
       c = c->next, e = e->next) {
    EXPECT_EQ(c->data_len, e->data_len);
  }
  EXPECT_EQ(copy->port, expected->port);
  EXPECT_EQ(copy->vlan_tci, expected->vlan_tci);
  EXPECT_EQ(copy->vlan_tci_outer, expected->vlan_tci_outer);
  EXPECT_EQ(copy->tx_offload, expected->tx_offload);
  EXPECT_EQ(std::memcmp(&copy->hash, &expected->hash, sizeof(copy->hash)), 0);
  EXPECT_EQ(copy->packet_type, expected->packet_type);
  EXPECT_EQ(copy->ol_flags, expected->ol_flags);
  EXPECT_EQ(std::memcmp(copy->dynfield1, expected->dynfield1,
                        sizeof(copy->dynfield1)),
            0);
  EXPECT_EQ(rte_mbuf_refcnt_read(copy), 1);
  EXPECT_TRUE(RTE_MBUF_DIRECT(copy));
  EXPECT_EQ(AllBytes(copy), AllBytes(expected));
  EXPECT_EQ(std::memcmp(bess::PacketRef(copy).metadata(),
                        bess::PacketRef(expected).metadata(), SNBUF_METADATA),
            0);

  const std::vector<uint8_t> src_bytes = AllBytes(src);
  const uint8_t src_metadata = bess::PacketRef(src).metadata<uint8_t *>()[0];
  EXPECT_NE(copy->buf_addr, src->buf_addr);
  bess::PacketRef(copy).head_data<uint8_t *>()[0] ^= 0xffu;
  bess::PacketRef(copy).metadata<uint8_t *>()[0] ^= 0xffu;
  EXPECT_EQ(AllBytes(src), src_bytes);
  EXPECT_EQ(bess::PacketRef(src).metadata<uint8_t *>()[0], src_metadata);
}

// One-segment packets take the bulk path: each copy equals the one
// PacketCopyWithMetadata makes -- bytes, lengths, the default headroom
// whatever the source's, header fields, ol_flags without the indirect bit
// (the clone), dynamic fields, metadata -- and owns its storage.
TEST(PacketCopyBulkTest, LinearCopiesMatchPacketCopyWithMetadata) {
  bess::PlainPacketPool pool(64);
  std::vector<bess::PacketHandle> srcs = {
      MarkedPacket(&pool, 1, 1),    MarkedPacket(&pool, 60, 2),
      MarkedPacket(&pool, 64, 3),   MarkedPacket(&pool, 65, 4),
      MarkedPacket(&pool, 1514, 5), MarkedPacket(&pool, 60, 6, 40)};
  for (bess::PacketHandle src : srcs) {
    ASSERT_NE(src, nullptr);
  }
  bess::PacketHandle marked = MarkedPacket(&pool, 100, 7);
  ASSERT_NE(marked, nullptr);
  bess::PacketHandle clone = bess::PacketCloneWithMetadata(marked);
  ASSERT_NE(clone, nullptr);
  ASSERT_NE(clone->ol_flags & RTE_MBUF_F_INDIRECT, 0u);
  srcs.push_back(clone);

  constexpr size_t kCopies = 3;
  std::vector<bess::PacketHandle> dsts(srcs.size() * kCopies, nullptr);
  bess::PacketCopyBulkWithMetadata(srcs.data(), srcs.size(), kCopies,
                                   dsts.data());
  for (bess::PacketHandle dst : dsts) {
    ASSERT_NE(dst, nullptr);
  }
  for (size_t i = 0; i < srcs.size(); i++) {
    for (size_t k = 0; k < kCopies; k++) {
      SCOPED_TRACE(testing::Message() << "packet " << i << " copy " << k);
      bess::PacketHandle expected = bess::PacketCopyWithMetadata(srcs[i]);
      ExpectSameCopy(expected, dsts[i * kCopies + k], srcs[i]);
      if (k > 0) {
        EXPECT_NE(dsts[i * kCopies + k]->buf_addr,
                  dsts[i * kCopies + k - 1]->buf_addr);
      }
      bess::PacketFree(expected);
    }
  }

  bess::PacketFreeBulk(dsts.data(), dsts.size());
  bess::PacketFreeBulk(srcs.data(), srcs.size());
  bess::PacketFree(marked);
  EXPECT_EQ(pool.Size(), pool.Capacity());
}

// The packets the bulk cannot copy keep PacketCopyWithMetadata's copy in
// their own slots, between bulk-copied ones: a chain (also first, so not
// what picks the pool), another pool's packet, and one too long for a fresh
// mbuf's headroom (a chain copy). An empty packet among them is bulk-copied
// to the same empty packet PacketCopyWithMetadata makes.
TEST(PacketCopyBulkTest, OtherPacketsKeepPacketCopyWithMetadata) {
  bess::PlainPacketPool pool(64);
  bess::PlainPacketPool other_pool(16);
  std::vector<uint8_t> chain_bytes(pool.data_room_size() + 64);
  for (size_t i = 0; i < chain_bytes.size(); i++) {
    chain_bytes[i] = static_cast<uint8_t>(0xff - i);
  }
  bess::PacketHandle chain =
      pool.AllocCopy(chain_bytes.data(), chain_bytes.size());
  ASSERT_NE(chain, nullptr);
  ASSERT_EQ(chain->nb_segs, 2);
  bess::PacketRef(chain).metadata<uint32_t *>()[0] = 0xdeadbeef;
  bess::PacketHandle empty = MarkedPacket(&pool, 0, 9);
  ASSERT_NE(empty, nullptr);
  const std::vector<bess::PacketHandle> srcs = {
      chain,
      MarkedPacket(&pool, 60, 10),
      empty,
      MarkedPacket(&other_pool, 60, 11),
      MarkedPacket(&pool, 61, 12),
      MarkedPacket(&pool, pool.data_room_size(), 13, 64)};
  for (bess::PacketHandle src : srcs) {
    ASSERT_NE(src, nullptr);
  }

  constexpr size_t kCopies = 2;
  std::vector<bess::PacketHandle> dsts(srcs.size() * kCopies, nullptr);
  bess::PacketCopyBulkWithMetadata(srcs.data(), srcs.size(), kCopies,
                                   dsts.data());
  for (size_t i = 0; i < srcs.size(); i++) {
    for (size_t k = 0; k < kCopies; k++) {
      SCOPED_TRACE(testing::Message() << "packet " << i << " copy " << k);
      bess::PacketHandle copy = dsts[i * kCopies + k];
      ASSERT_NE(copy, nullptr);
      if (srcs[i] == empty) {
        EXPECT_EQ(copy->pkt_len, 0u);
      }
      if (srcs[i] == srcs.back()) {
        EXPECT_EQ(srcs[i]->nb_segs, 1);
        EXPECT_EQ(copy->nb_segs, 2);
      }
      bess::PacketHandle expected = bess::PacketCopyWithMetadata(srcs[i]);
      ExpectSameCopy(expected, copy, srcs[i]);
      bess::PacketFree(expected);
      bess::PacketFree(copy);
    }
  }

  for (bess::PacketHandle src : srcs) {
    bess::PacketFree(src);
  }
  EXPECT_EQ(pool.Size(), pool.Capacity());
  EXPECT_EQ(other_pool.Size(), other_pool.Capacity());
}

// When the pool cannot give every copy at once, the copies are made one at
// a time in order, as PacketCopyWithMetadata makes them: the first ones get
// the packets left, the rest are nullptr.
TEST(PacketCopyBulkTest, BulkFailureCopiesOneAtATimeInOrder) {
  bess::PlainPacketPool pool(8);
  const std::vector<bess::PacketHandle> srcs = {MarkedPacket(&pool, 60, 1),
                                                MarkedPacket(&pool, 60, 2),
                                                MarkedPacket(&pool, 60, 3)};
  for (bess::PacketHandle src : srcs) {
    ASSERT_NE(src, nullptr);
  }
  constexpr size_t kCopies = 3;
  const size_t left = pool.Size();
  ASSERT_GT(left, 0u);
  ASSERT_LT(left, srcs.size() * kCopies);

  std::vector<bess::PacketHandle> dsts(srcs.size() * kCopies, nullptr);
  bess::PacketCopyBulkWithMetadata(srcs.data(), srcs.size(), kCopies,
                                   dsts.data());
  for (size_t slot = 0; slot < dsts.size(); slot++) {
    SCOPED_TRACE(testing::Message() << "slot " << slot);
    if (slot >= left) {
      EXPECT_EQ(dsts[slot], nullptr);
      continue;
    }
    bess::PacketHandle src = srcs[slot / kCopies];
    ASSERT_NE(dsts[slot], nullptr);
    EXPECT_EQ(AllBytes(dsts[slot]), AllBytes(src));
    EXPECT_EQ(std::memcmp(bess::PacketRef(dsts[slot]).metadata(),
                          bess::PacketRef(src).metadata(), SNBUF_METADATA),
              0);
    bess::PacketFree(dsts[slot]);
  }

  for (bess::PacketHandle src : srcs) {
    bess::PacketFree(src);
  }
  EXPECT_EQ(pool.Size(), pool.Capacity());
}

TEST(PacketPoolTest, AllocationRejectsOversizeAndBulkFailureIsAtomic) {
  bess::PlainPacketPool pool(4);

  EXPECT_EQ(pool.Alloc(pool.data_room_size() + 1), nullptr);

  bess::PacketHandle held[4];
  ASSERT_TRUE(pool.AllocBulk(held, 4, pool.data_room_size()));

  bess::PacketHandle extra[1] = {nullptr};
  EXPECT_FALSE(pool.AllocBulk(extra, 1, 0));
  EXPECT_EQ(extra[0], nullptr);

  bess::PacketFreeBulk(held, 4);
}

TEST(PacketPoolTest, SupportsIndependentPayloadRoomSizes) {
  bess::PlainPacketPool small_pool(4, -1, 512);
  bess::PlainPacketPool large_pool(4, -1, 4096);

  EXPECT_EQ(small_pool.data_room_size(), 512u);
  EXPECT_EQ(large_pool.data_room_size(), 4096u);
  EXPECT_EQ(rte_pktmbuf_data_room_size(small_pool.pool()),
            RTE_PKTMBUF_HEADROOM + 512);
  EXPECT_EQ(rte_pktmbuf_data_room_size(large_pool.pool()),
            RTE_PKTMBUF_HEADROOM + 4096);

  bess::PacketHandle small = small_pool.Alloc();
  bess::PacketHandle large = large_pool.Alloc();
  ASSERT_NE(small, nullptr);
  ASSERT_NE(large, nullptr);
  EXPECT_EQ(bess::PacketRef(small).tailroom(), 512);
  EXPECT_EQ(bess::PacketRef(large).tailroom(), 4096);
  EXPECT_EQ(small_pool.Alloc(513), nullptr);
  EXPECT_EQ(large_pool.Alloc(4097), nullptr);

  bess::PacketFree(small);
  bess::PacketFree(large);
}

TEST(PacketPoolTest, BulkAllocationInitializesFreshNativeState) {
  bess::PlainPacketPool pool(8);

  EXPECT_TRUE(pool.AllocBulk(nullptr, 0, pool.data_room_size() + 1));
  bess::PacketFreeBulk(nullptr, 0);

  bess::PacketHandle pkts[4] = {};
  ASSERT_TRUE(pool.AllocBulk(pkts, 4, 64));
  EXPECT_TRUE(bess::detail::PacketFreeBulkRawEligible(pkts, 4));
  for (bess::PacketHandle pkt : pkts) {
    ASSERT_NE(pkt, nullptr);
    EXPECT_EQ(pkt->pool, pool.pool());
    EXPECT_NE(pkt->buf_addr, nullptr);
    EXPECT_EQ(pkt->buf_len, rte_pktmbuf_data_room_size(pool.pool()));
    EXPECT_EQ(pkt->priv_size, bess::kPacketPrivateSize);
    EXPECT_NE(rte_mbuf_to_priv(pkt), nullptr);
    EXPECT_EQ(pkt->pkt_len, 64u);
    EXPECT_EQ(pkt->data_len, 64);
    EXPECT_EQ(pkt->data_off, RTE_PKTMBUF_HEADROOM);
    EXPECT_EQ(pkt->port, RTE_MBUF_PORT_INVALID);
    EXPECT_EQ(pkt->ol_flags, 0u);
    EXPECT_EQ(pkt->packet_type, 0u);
    EXPECT_EQ(pkt->tx_offload, 0u);
    EXPECT_EQ(pkt->vlan_tci, 0);
    EXPECT_EQ(pkt->vlan_tci_outer, 0);
    EXPECT_EQ(rte_mbuf_refcnt_read(pkt), 1);
    EXPECT_EQ(pkt->nb_segs, 1);
    EXPECT_EQ(pkt->next, nullptr);
    EXPECT_TRUE(RTE_MBUF_DIRECT(pkt));
    bess::PacketRef ref(pkt);
    ref.metadata<uint32_t *>()[0] = 0x13579bdf;
    EXPECT_EQ(ref.metadata<uint32_t *>()[0], 0x13579bdfu);

    pkt->pkt_len = 999;
    pkt->data_len = 999;
    pkt->data_off = 0;
    pkt->port = 7;
    pkt->ol_flags = RTE_MBUF_F_TX_IPV4;
    pkt->packet_type = 123;
    pkt->tx_offload = 0x1234;
    pkt->vlan_tci = 0x1234;
    pkt->vlan_tci_outer = 0x5678;
  }
  bess::PacketFreeBulk(pkts, 4);

  bess::PacketHandle reused[4] = {};
  ASSERT_TRUE(pool.AllocBulk(reused, 4, 32));
  EXPECT_TRUE(bess::detail::PacketFreeBulkRawEligible(reused, 4));
  for (bess::PacketHandle pkt : reused) {
    ASSERT_NE(pkt, nullptr);
    EXPECT_EQ(pkt->pkt_len, 32u);
    EXPECT_EQ(pkt->data_len, 32);
    EXPECT_EQ(pkt->data_off, RTE_PKTMBUF_HEADROOM);
    EXPECT_EQ(pkt->port, RTE_MBUF_PORT_INVALID);
    EXPECT_EQ(pkt->ol_flags, 0u);
    EXPECT_EQ(pkt->packet_type, 0u);
    // tx_offload and vlan_tci_outer are not reset on reuse (D-097): with
    // ol_flags clear they mean nothing, and the TX finalization that sets
    // offload flags writes tx_offload whole (PacketTxChecksumTest).
    EXPECT_EQ(pkt->vlan_tci, 0);
    EXPECT_EQ(rte_mbuf_refcnt_read(pkt), 1);
    EXPECT_EQ(pkt->nb_segs, 1);
    EXPECT_EQ(pkt->next, nullptr);

    bess::PacketRef ref(pkt);
    ref.metadata<uint32_t *>()[0] = 0xdeadbeef;
    EXPECT_EQ(ref.metadata<uint32_t *>()[0], 0xdeadbeefu);
  }
  bess::PacketFreeBulk(reused, 4);
}

TEST(PacketOwnershipTest, BulkFreeFallsBackForMixedPools) {
  bess::PlainPacketPool first_pool(4);
  bess::PlainPacketPool second_pool(4);
  bess::PacketHandle pkts[2] = {first_pool.Alloc(), second_pool.Alloc()};
  ASSERT_NE(pkts[0], nullptr);
  ASSERT_NE(pkts[1], nullptr);

  EXPECT_FALSE(bess::detail::PacketFreeBulkRawEligible(pkts, 2));
  bess::PacketFreeBulk(pkts, 2);
  EXPECT_EQ(first_pool.Size(), 4);
  EXPECT_EQ(second_pool.Size(), 4);
}

// A null in a batch is a bug upstream: a debug build stops at it (D-097); a
// release build does not pay a check per packet for it.
#ifndef NDEBUG
TEST(PacketOwnershipDeathTest, BulkFreeOfANullElementIsABug) {
  bess::PlainPacketPool pool(4);
  bess::PacketHandle pkts[3] = {pool.Alloc(), nullptr, pool.Alloc()};
  ASSERT_NE(pkts[0], nullptr);
  ASSERT_NE(pkts[2], nullptr);
  EXPECT_FALSE(bess::detail::PacketFreeBulkRawEligible(pkts, 3));
  EXPECT_DEATH(bess::PacketFreeBulk(pkts, 3), "null packet");
  bess::PacketFree(pkts[0]);
  bess::PacketFree(pkts[2]);
}
#endif

TEST(PacketOwnershipTest, BulkFreeFallsBackForMultisegmentPackets) {
  bess::PlainPacketPool pool(8);
  bess::PacketHandle first = pool.Alloc();
  bess::PacketHandle second = pool.Alloc();
  ASSERT_NE(first, nullptr);
  ASSERT_NE(second, nullptr);

  bess::PacketRef first_ref(first);
  bess::PacketRef second_ref(second);
  ASSERT_NE(first_ref.append(32), nullptr);
  ASSERT_NE(second_ref.append(16), nullptr);
  first_ref.set_next(second_ref);
  first_ref.set_nb_segs(2);
  first_ref.set_total_len(first_ref.total_len() + second_ref.total_len());

  bess::PacketHandle chain[1] = {first};
  EXPECT_FALSE(bess::detail::PacketFreeBulkRawEligible(chain, 1));
  bess::PacketFreeBulk(chain, 1);
  EXPECT_EQ(pool.Size(), 8);
}

TEST(PacketOwnershipTest, BulkFreeFallsBackForSharedReference) {
  bess::PlainPacketPool pool(4);
  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(pkt, nullptr);
  rte_mbuf_refcnt_update(pkt, 1);
  EXPECT_EQ(rte_mbuf_refcnt_read(pkt), 2);

  EXPECT_FALSE(bess::detail::PacketFreeBulkRawEligible(&pkt, 1));
  bess::PacketFreeBulk(&pkt, 1);
  EXPECT_EQ(rte_mbuf_refcnt_read(pkt), 1);
  bess::PacketFree(pkt);
  EXPECT_EQ(pool.Size(), 4);
}

TEST(PacketOwnershipTest, BulkFreeFallsBackForIndirectClone) {
  bess::PlainPacketPool pool(8);
  bess::PacketHandle original = pool.Alloc();
  ASSERT_NE(original, nullptr);
  ASSERT_NE(bess::PacketRef(original).append(32), nullptr);

  bess::PacketHandle clone = bess::PacketClone(original);
  ASSERT_NE(clone, nullptr);
  EXPECT_FALSE(RTE_MBUF_DIRECT(clone));
  EXPECT_FALSE(bess::detail::PacketFreeBulkRawEligible(&clone, 1));

  bess::PacketFreeBulk(&clone, 1);
  EXPECT_EQ(rte_mbuf_refcnt_read(original), 1);
  bess::PacketFree(original);
  EXPECT_EQ(pool.Size(), 8);
}

TEST(PacketBatchTest, HandlesAndRefsShareNativeIdentity) {
  bess::PlainPacketPool pool(16);
  bess::PacketBatch batch;
  batch.clear();

  bess::PacketHandle pkt = pool.Alloc();
  ASSERT_NE(pkt, nullptr);
  batch.add(bess::PacketRef(pkt));

  EXPECT_EQ(batch.cnt(), 1);
  EXPECT_EQ(batch.handles()[0], pkt);
  EXPECT_EQ(batch.packet(0).handle(), pkt);
  const bess::PacketBatch &const_batch = batch;
  EXPECT_EQ(const_batch.packet(0).handle(), pkt);

  bess::PacketBatch copy;
  copy.Copy(&batch);
  EXPECT_EQ(copy.cnt(), 1);
  EXPECT_EQ(copy.handles()[0], pkt);

  copy.packet(0).set_data_len(5);
  EXPECT_EQ(pkt->data_len, 5);
  EXPECT_EQ(batch.packet(0).data_len(), 5);

  bess::PacketFreeBatch(&batch);
}

struct ExternalBufferOwner {
  int *free_count;
};

void FreeExternalBuffer(void *addr, void *opaque) {
  auto *owner = static_cast<ExternalBufferOwner *>(opaque);
  ++*owner->free_count;
  delete[] static_cast<unsigned char *>(addr);
  delete owner;
}

TEST(PacketOwnershipTest, NativeExternalBufferFreeCallbackRuns) {
  bess::PlainPacketPool pool(4);

  int free_count = 0;
  auto *buffer = new unsigned char[4096];
  auto *owner = new ExternalBufferOwner{&free_count};
  uint16_t buffer_len = 4096;
  rte_mbuf_ext_shared_info *shinfo = rte_pktmbuf_ext_shinfo_init_helper(
      buffer, &buffer_len, FreeExternalBuffer, owner);
  ASSERT_NE(shinfo, nullptr);

  bess::PacketHandle pkt =
      pool.AllocExternal(buffer, RTE_BAD_IOVA, buffer_len, shinfo);
  ASSERT_NE(pkt, nullptr);
  bess::PacketRef ref(pkt);

  EXPECT_EQ(ref.head_data<const unsigned char *>(),
            buffer + RTE_PKTMBUF_HEADROOM);
  EXPECT_EQ(ref.headroom(), RTE_PKTMBUF_HEADROOM);
  EXPECT_EQ(ref.tailroom(), buffer_len - RTE_PKTMBUF_HEADROOM);
  ASSERT_NE(ref.append(32), nullptr);
  EXPECT_EQ(ref.data_len(), 32);

  EXPECT_FALSE(bess::detail::PacketFreeBulkRawEligible(&pkt, 1));
  bess::PacketFreeBulk(&pkt, 1);
  EXPECT_EQ(free_count, 1);
}

TEST(PacketCloneTest, DestructionOrderingReleasesSharedStorage) {
  bess::PlainPacketPool pool(8);

  for (bool free_source_first : {true, false}) {
    bess::PacketHandle source = pool.Alloc();
    ASSERT_NE(source, nullptr);
    ASSERT_NE(bess::PacketRef(source).append(32), nullptr);

    bess::PacketHandle clone = bess::PacketClone(source);
    ASSERT_NE(clone, nullptr);
    EXPECT_FALSE(RTE_MBUF_DIRECT(clone));
    EXPECT_EQ(rte_mbuf_refcnt_read(source), 2);
    EXPECT_EQ(bess::PacketRef(clone).head_data(), bess::PacketRef(source).head_data());

    if (free_source_first) {
      bess::PacketFree(source);
      EXPECT_EQ(pool.Size(), 6);
      bess::PacketFree(clone);
    } else {
      bess::PacketFree(clone);
      EXPECT_EQ(pool.Size(), 7);
      bess::PacketFree(source);
    }
    EXPECT_EQ(pool.Size(), pool.Capacity());
  }
}

TEST(PacketCloneTest, ClonesEverySegmentOfAChain) {
  bess::PlainPacketPool pool(8);
  const size_t len = pool.data_room_size() + 64;
  std::vector<uint8_t> input(len, 0x5a);
  bess::PacketHandle source = pool.AllocCopy(input.data(), input.size());
  ASSERT_NE(source, nullptr);

  bess::PacketHandle clone = bess::PacketClone(source);
  ASSERT_NE(clone, nullptr);
  ASSERT_NE(clone->next, nullptr);
  EXPECT_EQ(clone->nb_segs, source->nb_segs);
  EXPECT_EQ(clone->pkt_len, source->pkt_len);
  EXPECT_TRUE(RTE_MBUF_CLONED(clone));
  EXPECT_TRUE(RTE_MBUF_CLONED(clone->next));
  EXPECT_EQ(rte_mbuf_refcnt_read(source), 2);
  EXPECT_EQ(rte_mbuf_refcnt_read(source->next), 2);
  EXPECT_EQ(clone->buf_addr, source->buf_addr);
  EXPECT_EQ(clone->next->buf_addr, source->next->buf_addr);

  bess::PacketFree(source);
  EXPECT_EQ(pool.Size(), 4);
  bess::PacketFree(clone);
  EXPECT_EQ(pool.Size(), pool.Capacity());
}

TEST(PacketCloneTest, ExternalBufferCallbackWaitsForLastClone) {
  bess::PlainPacketPool pool(4);
  int free_count = 0;
  auto *buffer = new unsigned char[4096];
  auto *owner = new ExternalBufferOwner{&free_count};
  uint16_t buffer_len = 4096;
  rte_mbuf_ext_shared_info *shinfo = rte_pktmbuf_ext_shinfo_init_helper(
      buffer, &buffer_len, FreeExternalBuffer, owner);
  ASSERT_NE(shinfo, nullptr);

  bess::PacketHandle source =
      pool.AllocExternal(buffer, RTE_BAD_IOVA, buffer_len, shinfo, 64);
  ASSERT_NE(source, nullptr);
  bess::PacketHandle clone = bess::PacketClone(source);
  ASSERT_NE(clone, nullptr);
  EXPECT_TRUE(RTE_MBUF_HAS_EXTBUF(clone));
  EXPECT_EQ(rte_mbuf_ext_refcnt_read(shinfo), 2);

  bess::PacketFree(source);
  EXPECT_EQ(free_count, 0);
  bess::PacketFree(clone);
  EXPECT_EQ(free_count, 1);
  EXPECT_EQ(pool.Size(), pool.Capacity());
}

// A batch of `mbufs`' addresses, in order. KeepIf never dereferences a
// handle, so these need no buffer.
template <size_t n>
bess::PacketBatch BatchOf(std::array<rte_mbuf, n> &mbufs) {
  bess::PacketBatch batch;
  batch.clear();
  for (rte_mbuf &m : mbufs) {
    batch.add(&m);
  }
  return batch;
}

std::vector<bess::PacketHandle> Handles(const bess::PacketBatch &batch) {
  return {batch.handles(), batch.handles() + batch.cnt()};
}

// Every packet goes through `keep` once, in order and with its index, and the
// kept ones stay in order with the count right, wherever the drops are: none,
// first, middle, last, at both ends, a run, and all of them.
TEST(PacketBatchTest, KeepIfKeepsOrderAndCountWhereverPacketsDrop) {
  std::array<rte_mbuf, 6> mbufs{};
  const int n = static_cast<int>(mbufs.size());
  const std::vector<std::vector<int>> patterns = {
      {}, {0}, {2}, {5}, {0, 5}, {1, 2, 3}, {0, 1, 2, 3, 4, 5}};
  for (const std::vector<int> &drop : patterns) {
    SCOPED_TRACE(::testing::PrintToString(drop));
    bess::PacketBatch batch = BatchOf(mbufs);
    std::vector<int> seen;
    std::vector<bess::PacketHandle> dropped;
    batch.KeepIf([&](bess::PacketHandle &pkt, int i) {
      EXPECT_EQ(&mbufs[static_cast<size_t>(i)], pkt);
      seen.push_back(i);
      if (std::find(drop.begin(), drop.end(), i) != drop.end()) {
        dropped.push_back(pkt);
        return false;
      }
      return true;
    });
    std::vector<int> all;
    std::vector<bess::PacketHandle> want_kept;
    std::vector<bess::PacketHandle> want_dropped;
    for (int i = 0; i < n; i++) {
      all.push_back(i);
      const bool drops = std::find(drop.begin(), drop.end(), i) != drop.end();
      (drops ? want_dropped : want_kept).push_back(&mbufs[static_cast<size_t>(i)]);
    }
    EXPECT_EQ(all, seen);
    EXPECT_EQ(want_dropped, dropped);
    EXPECT_EQ(want_kept, Handles(batch));
  }
}

// A handle `keep` replaces (with a copy, say) is the one kept, before the
// first drop and after it.
TEST(PacketBatchTest, KeepIfKeepsTheHandleKeepLeaves) {
  std::array<rte_mbuf, 5> mbufs{};
  std::array<rte_mbuf, 5> copies{};
  bess::PacketBatch batch = BatchOf(mbufs);
  batch.KeepIf([&](bess::PacketHandle &pkt, int i) {
    if (i == 2) {
      return false;
    }
    if (i == 1 || i == 3) {
      pkt = &copies[static_cast<size_t>(i)];
    }
    return true;
  });
  EXPECT_EQ((std::vector<bess::PacketHandle>{&mbufs[0], &copies[1], &copies[3], &mbufs[4]}),
            Handles(batch));

  bess::PacketBatch untouched = BatchOf(mbufs);
  untouched.KeepIf([&](bess::PacketHandle &pkt, int i) {
    if (i == 4) {
      pkt = &copies[4];
    }
    return true;
  });
  EXPECT_EQ((std::vector<bess::PacketHandle>{&mbufs[0], &mbufs[1], &mbufs[2], &mbufs[3],
                                             &copies[4]}),
            Handles(untouched));
}

// An empty batch calls nothing and stays empty.
TEST(PacketBatchTest, KeepIfOnAnEmptyBatch) {
  bess::PacketBatch batch;
  batch.clear();
  int calls = 0;
  batch.KeepIf([&](bess::PacketHandle &, int) {
    calls++;
    return true;
  });
  EXPECT_EQ(0, calls);
  EXPECT_EQ(0, batch.cnt());
}

}  // namespace
