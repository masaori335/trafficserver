/** @file

  A brief file description

  @section license License

  Licensed to the Apache Software Foundation (ASF) under one
  or more contributor license agreements.  See the NOTICE file
  distributed with this work for additional information
  regarding copyright ownership.  The ASF licenses this file
  to you under the Apache License, Version 2.0 (the
  "License"); you may not use this file except in compliance
  with the License.  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
 */

#include "main.h"
#include "DirectoryTestAccess.h"
#include "test_doubles.h"

#include "../P_CacheInternal.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>

// Required by main.h
int  cache_vols           = 1;
bool reuse_existing_cache = false;

struct AddWriterBranchTest {
  int  initial_buffer_size{};
  int  agg_len{};
  int  header_len{};
  int  write_len{};
  int  readers{};
  bool result{};
};

std::array<AddWriterBranchTest, 32> add_writer_branch_test_cases = {
  {
   {0, 0, 0, 0, 0, true},
   {0, 0, 0, 0, 1, true},
   {0, 0, 0, 1, 0, true},
   {0, 0, 0, 1, 1, true},
   {0, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 0, false},
   {0, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 1, false},
   {0, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 0, false},
   {0, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 1, false},
   {0, AGG_SIZE + 1, 0, 0, 0, false},
   {0, AGG_SIZE + 1, 0, 0, 1, false},
   {0, AGG_SIZE + 1, 0, 1, 0, false},
   {0, AGG_SIZE + 1, 0, 1, 1, false},
   {0, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 0, false},
   {0, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 1, false},
   {0, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 0, false},
   {0, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 1, false},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, 0, 0, 0, true},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, 0, 0, 1, true},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, 0, 1, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, 0, 1, 1, true},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 1, false},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, 0, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 1, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, 0, 0, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, 0, 0, 1, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, 0, 1, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, 0, 1, 1, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 0, 1, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 0, false},
   {AGG_SIZE + cache_config_agg_write_backlog, AGG_SIZE + 1, MAX_FRAG_SIZE + 1 - sizeof(Doc), 1, 1, false},
   }
};

// We can't return a stripe from this function because the copy
// and move constructors are deleted.
static std::FILE *
init_stripe_for_writing(StripeSM &stripe, CacheVol &cache_vol)
{
  StripeHeaderFooter &header{*DirectoryTestAccess::header(stripe.directory)};

  stripe.cache_vol                             = &cache_vol;
  cache_rsb.write_bytes                        = ts::Metrics::Counter::createPtr("unit_test.write.bytes");
  stripe.cache_vol->vol_rsb.write_bytes        = ts::Metrics::Counter::createPtr("unit_test.write.bytes");
  cache_rsb.gc_frags_evacuated                 = ts::Metrics::Counter::createPtr("unit_test.gc.frags.evacuated");
  stripe.cache_vol->vol_rsb.gc_frags_evacuated = ts::Metrics::Counter::createPtr("unit_test.gc.frags.evacuated");

  stripe.sector_size = 256;

  // This is the minimum value for header.write_pos. Offsets are calculated
  // based on the distance of the write_pos from this point. If we ever move
  // the write head before the start of the stripe data section, we will
  // underflow offset calculations and end up in big trouble.
  header.write_pos = stripe.start;
  header.agg_pos   = 1;
  header.phase     = 0;
  return attach_tmpfile_to_stripe(stripe);
}

TEST_CASE("The behavior of StripeSM::add_writer.")
{
  FakeVC    vc;
  CacheDisk disk;
  init_disk(disk);
  StripeSM stripe{&disk, 10, 0};

  SECTION("Branch tests.")
  {
    AddWriterBranchTest test_parameters = GENERATE(from_range(add_writer_branch_test_cases));
    INFO("Initial buffer size: " << test_parameters.initial_buffer_size);
    INFO("VC agg_len: " << test_parameters.agg_len);
    INFO("VC header length: " << test_parameters.header_len);
    INFO("VC write length: " << test_parameters.write_len);
    INFO("VC readers: " << test_parameters.readers);
    INFO("Expected result: " << (test_parameters.result ? "true" : "false"));
    vc.set_agg_len(AGG_SIZE);
    for (int pending = 0; pending <= test_parameters.initial_buffer_size; pending += AGG_SIZE) {
      stripe.add_writer(&vc);
    }
    vc.set_agg_len(test_parameters.agg_len);
    vc.set_write_len(test_parameters.write_len);
    vc.set_header_len(test_parameters.header_len);
    vc.set_readers(test_parameters.readers);
    bool result = stripe.add_writer(&vc);
    CHECK(test_parameters.result == result);
  }

  SECTION("Boundary cases.")
  {
    SECTION("agg_len")
    {
      vc.set_agg_len(AGG_SIZE);
      bool result = stripe.add_writer(&vc);
      CHECK(true == result);
    }

    SECTION("header_len")
    {
      vc.set_header_len(MAX_FRAG_SIZE - sizeof(Doc));
      bool result = stripe.add_writer(&vc);
      CHECK(true == result);
    }

    SECTION("initial pending bytes")
    {
      vc.set_agg_len(1);
      for (int pending = 0; pending < AGG_SIZE + cache_config_agg_write_backlog; pending += 1) {
        stripe.add_writer(&vc);
      }
      bool result = stripe.add_writer(&vc);
      CHECK(true == result);
    }
  }
}

// This test case demonstrates how to set up a StripeSM and make
// a call to aggWrite without causing memory errors. It uses a
// tmpfile for the StripeSM to write to.
TEST_CASE("aggWrite behavior with f.evacuator unset")
{
  CacheDisk disk;
  init_disk(disk);
  StripeSM            stripe{&disk, 10, 0};
  StripeHeaderFooter &header{*DirectoryTestAccess::header(stripe.directory)};
  CacheVol            cache_vol;
  auto               *file{init_stripe_for_writing(stripe, cache_vol)};
  WaitingVC           vc{&stripe};
  char const         *source = "yay";
  vc.set_test_data(source, 4);
  vc.set_write_len(4);
  vc.set_agg_len(stripe.round_to_approx_size(vc.write_len + vc.header_len + vc.frag_len));
  stripe.add_writer(&vc);

  SECTION("Given the aggregation buffer is only partially full and no sync, "
          "when we call aggWrite, "
          "then nothing should be written to disk.")
  {
    header.agg_pos = 0;
    {
      SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
      stripe.aggWrite(EVENT_NONE, 0);
    }
    vc.wait_for_callback();
    CHECK(0 == header.agg_pos);
  }

  SECTION("Given the aggregation buffer is partially full, sync is set, "
          "and checksums are enabled, "
          "when we schedule aggWrite with a VC buffer containing 'yay', ")
  {
    cache_config_enable_checksum = true;
    vc.f.sync                    = 1;
    vc.f.use_first_key           = 1;
    vc.write_serial              = 1;
    header.write_serial          = 10;
    int document_offset          = header.write_pos;
    {
      SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
      stripe.aggWrite(EVENT_NONE, 0);
    }
    vc.wait_for_callback();

    SECTION("then some bytes should be written to disk")
    {
      CHECK(0 < header.agg_pos);
    }

    Doc doc;

    std::size_t documents_read{};
    {
      // Other threads are still alive and may interact with the
      // cache periodically, so we should always grab the lock
      // whenever we interact with the underlying file.
      SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
      fseek(file, document_offset, SEEK_SET);
      documents_read = fread(&doc, sizeof(Doc), 1, file);
    }
    REQUIRE(1 == documents_read);

    // An incorrect magic value would indicate that the document is corrupt.
    REQUIRE(DOC_MAGIC == doc.magic);

    SECTION("then the document should be single fragment.")
    {
      CHECK(doc.single_fragment());
    }

    SECTION("then the document header length should be 0.")
    {
      CHECK(0 == doc.hlen);
    }

    SECTION("then the document length should be sizeof(Doc) + 4.")
    {
      CHECK(sizeof(Doc) + 4 == doc.len);
    }

    SECTION("then the document checksum should be correct.")
    {
      std::uint32_t expected = 'y' + 'a' + 'y' + '\0';
      CHECK(expected == doc.checksum);
    }

    SECTION("then the document data should contain 'yay'.")
    {
      std::size_t data_buffers_read{};
      char       *data = new char[doc.data_len()];
      {
        SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
        fseek(file, document_offset + doc.prefix_len(), SEEK_SET);
        data_buffers_read = fread(data, doc.data_len(), 1, file);
      }
      REQUIRE(1 == data_buffers_read);
      INFO("buffer content is \"" << data << "\"");
      CHECK(0 == strncmp("yay", data, 3));
      delete[] data;
    }

    cache_config_enable_checksum = false;
  }
}

// When f.evacuator is set, vc.buf must contain a Doc object including headers
// and data.
// We don't use a CacheEvacuateDocVC because the behavior under test depends
// only on the presence of the f.evacuator flag.
TEST_CASE("aggWrite behavior with f.evacuator set")
{
  CacheDisk disk;
  init_disk(disk);
  StripeSM            stripe{&disk, 10, 0};
  StripeHeaderFooter &header{*DirectoryTestAccess::header(stripe.directory)};
  CacheVol            cache_vol;
  auto               *file{init_stripe_for_writing(stripe, cache_vol)};
  WaitingVC           vc{&stripe};
  char               *source = new char[sizeof(Doc) + 4]{};
  const char         *yay    = "yay";
  Doc                 doc{};
  doc.magic     = DOC_MAGIC;
  doc.len       = sizeof(Doc) + 4;
  doc.total_len = 4;
  doc.hlen      = 0;
  std::memcpy(source, &doc, sizeof(doc));
  std::memcpy(source + sizeof(Doc), yay, 4);
  vc.set_test_data(source, sizeof(Doc) + 4);
  vc.set_write_len(stripe.round_to_approx_size(doc.len));
  vc.set_agg_len(stripe.round_to_approx_size(vc.write_len + vc.header_len + vc.frag_len));
  vc.mark_as_evacuator();
  stripe.add_writer(&vc);

  SECTION("Given the aggregation buffer is partially full, sync is set, "
          "when we schedule aggWrite with a VC buffer containing 'yay', ")
  {
    vc.f.sync           = 1;
    vc.f.use_first_key  = 1;
    vc.write_serial     = 1;
    header.write_serial = 10;
    int document_offset = header.write_pos;
    {
      SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
      stripe.aggWrite(EVENT_NONE, 0);
    }
    vc.wait_for_callback();

    SECTION("then some bytes should be written to disk")
    {
      CHECK(0 < header.agg_pos);
    }

    Doc doc;

    std::size_t documents_read{};
    {
      // Other threads are still alive and may interact with the
      // cache periodically, so we should always grab the lock
      // whenever we interact with the underlying file.
      SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
      fseek(file, document_offset, SEEK_SET);
      documents_read = fread(&doc, sizeof(Doc), 1, file);
    }
    REQUIRE(1 == documents_read);

    // An incorrect magic value would indicate that the document is corrupt.
    REQUIRE(DOC_MAGIC == doc.magic);

    SECTION("then the document should be single fragment.")
    {
      CHECK(doc.single_fragment());
    }

    SECTION("then the document header length should be 0.")
    {
      CHECK(0 == doc.hlen);
    }

    SECTION("then the document length should be sizeof(Doc) + 4.")
    {
      CHECK(sizeof(Doc) + 4 == doc.len);
    }

    SECTION("then the document data should contain 'yay'.")
    {
      std::size_t data_buffers_read{};
      char       *data = new char[doc.data_len()];
      {
        SCOPED_MUTEX_LOCK(lock, stripe.mutex, this_ethread());
        fseek(file, document_offset + doc.prefix_len(), SEEK_SET);
        data_buffers_read = fread(data, doc.data_len(), 1, file);
      }
      REQUIRE(1 == data_buffers_read);
      INFO("buffer content is \"" << data << "\"");
      CHECK(0 == strncmp("yay", data, 3));
      delete[] data;
    }
  }

  delete[] source;
}

TEST_CASE("get_evac_bucket returns a mutable reference")
{
  CacheDisk disk;
  init_disk(disk);
  StripeSM stripe{&disk, 10, 0};

  EvacuationBlock b1;
  b1.init                 = 0;
  b1.readers              = 0;
  b1.earliest_evacuator   = nullptr;
  b1.evac_frags.link.next = nullptr;

  EvacuationBlock b2;
  b2.init                 = 0;
  b2.readers              = 0;
  b2.earliest_evacuator   = nullptr;
  b2.evac_frags.link.next = nullptr;

  REQUIRE(stripe.evac_bucket_valid(0));
  REQUIRE(stripe.get_evac_bucket(0).empty());

  stripe.get_evac_bucket(0).push(&b1);
  CHECK_FALSE(stripe.get_evac_bucket(0).empty());
  CHECK(stripe.get_evac_bucket(0).head == &b1);

  stripe.get_evac_bucket(0).push(&b2);
  CHECK(stripe.get_evac_bucket(0).head == &b2);
  CHECK(stripe.get_evac_bucket(0).head->link.next == &b1);
}

// Exposes the protected data_blocks so the test can size the stripe without a real disk.
struct HitEvacuateWindowStripe : StripeSM {
  using StripeSM::StripeSM;

  void
  set_data_blocks(off_t n)
  {
    data_blocks = n;
  }
};

static bool
in_hit_evacuate_window(StripeSM const &stripe, off_t offset)
{
  Dir dir;

  dir_clear(&dir);
  dir_set_offset(&dir, offset + 1); // within_hit_evacuate_window() subtracts 1
  return stripe.within_hit_evacuate_window(&dir);
}

TEST_CASE("hit evacuation window is the configured share of the stripe ahead of the write cursor")
{
  CacheDisk disk;
  init_disk(disk);
  HitEvacuateWindowStripe stripe{&disk, 10, 0};
  StripeHeaderFooter     &header{*DirectoryTestAccess::header(stripe.directory)};
  int const               saved_percent = cache_config_hit_evacuate_percent;

  header       = {};
  stripe.start = 0;

  off_t const store_blocks = 1000000;
  off_t const dir_blocks   = store_blocks * (STORE_BLOCK_SIZE / CACHE_BLOCK_SIZE);
  auto        cursor_at    = [&](off_t block) { header.write_pos = block * CACHE_BLOCK_SIZE - AGG_SIZE; };
  auto        percent      = [&](int tenths) { return dir_blocks * tenths / 1000; };

  stripe.set_data_blocks(store_blocks);
  cache_config_hit_evacuate_percent = 10;
  stripe.recompute_hit_evacuate_window();
  CHECK(stripe.hit_evacuate_window == dir_blocks / 10);

  SECTION("cursor in the middle of the stripe")
  {
    off_t const w = percent(200);

    cursor_at(w);
    CHECK(in_hit_evacuate_window(stripe, w));
    CHECK(in_hit_evacuate_window(stripe, w + percent(90)));
    CHECK_FALSE(in_hit_evacuate_window(stripe, w + percent(110)));
    CHECK_FALSE(in_hit_evacuate_window(stripe, w - percent(50)));
    CHECK_FALSE(in_hit_evacuate_window(stripe, w - percent(59)));
  }

  SECTION("window wraps past the end of the stripe")
  {
    off_t const w = percent(970);

    cursor_at(w);
    CHECK(in_hit_evacuate_window(stripe, w + percent(20)));
    CHECK(in_hit_evacuate_window(stripe, w + percent(50) - dir_blocks));
    CHECK_FALSE(in_hit_evacuate_window(stripe, w + percent(110) - dir_blocks));
    CHECK_FALSE(in_hit_evacuate_window(stripe, w - percent(50)));
  }

  SECTION("window of a multi-TiB stripe does not overflow")
  {
    off_t const big_store_blocks = off_t{10} * 1024 * 1024 * 1024 * 1024 / STORE_BLOCK_SIZE;

    stripe.set_data_blocks(big_store_blocks);
    stripe.recompute_hit_evacuate_window();
    CHECK(stripe.hit_evacuate_window == big_store_blocks * (STORE_BLOCK_SIZE / CACHE_BLOCK_SIZE) / 10);
    CHECK(stripe.hit_evacuate_window > INT32_MAX);
  }

  SECTION("0 percent disables hit evacuation")
  {
    cache_config_hit_evacuate_percent = 0;
    stripe.recompute_hit_evacuate_window();
    cursor_at(percent(200));
    CHECK_FALSE(in_hit_evacuate_window(stripe, percent(200) + 1));
  }

  cache_config_hit_evacuate_percent = saved_percent;
}

TEST_CASE("Directory header writers keep the cursor, the serials and the footer in step")
{
  constexpr std::uint32_t SECTOR_SIZE   = 512;  ///< Sector size reset() records.
  constexpr off_t         AGG_WRITE_LEN = 4096; ///< Bytes in one aggregate write.
  constexpr std::uint32_t SYNC_SERIAL   = 7;    ///< Serial set_sync_serial() stamps.

  CacheDisk disk;
  init_disk(disk);
  StripeSM                  stripe{&disk, 10, 0};
  Directory                &directory = stripe.directory;
  off_t const               start     = stripe.start;
  StripeHeaderFooter const &header    = *directory.get_header();
  StripeHeaderFooter const &footer    = *directory.get_footer();

  directory.reset(start, SECTOR_SIZE);

  SECTION("reset starts the cursor at the stripe start and copies the header into the footer")
  {
    CHECK(header.magic == STRIPE_MAGIC);
    CHECK(header.write_pos == start);
    CHECK(header.agg_pos == start);
    CHECK(header.last_write_pos == start);
    CHECK(header.phase == 0);
    CHECK(header.cycle == 0);
    CHECK(header.dirty == 0);
    CHECK(header.sector_size == SECTOR_SIZE);
    CHECK(footer.magic == STRIPE_MAGIC);
    CHECK(footer.write_pos == start);
  }

  SECTION("an aggregate write moves the cursor past its bytes and bumps the write serial")
  {
    std::uint32_t const write_serial = header.write_serial;

    directory.begin_agg_write(AGG_WRITE_LEN);
    CHECK(header.agg_pos == start + AGG_WRITE_LEN);
    CHECK(header.write_pos == start);

    directory.finish_agg_write(AGG_WRITE_LEN);
    CHECK(header.last_write_pos == start);
    CHECK(header.write_pos == start + AGG_WRITE_LEN);
    CHECK(header.write_pos == header.agg_pos);
    CHECK(header.write_serial == write_serial + 1);
  }

  SECTION("wrap restarts the cursor at the stripe start in the other phase")
  {
    directory.begin_agg_write(AGG_WRITE_LEN);
    directory.finish_agg_write(AGG_WRITE_LEN);

    directory.wrap(start);
    CHECK(header.write_pos == start);
    CHECK(header.agg_pos == start);
    CHECK(header.phase == 1);
    CHECK(header.cycle == 1);

    directory.wrap(start);
    CHECK(header.phase == 0);
    CHECK(header.cycle == 2);
  }

  SECTION("set_sync_serial stamps the header and the footer")
  {
    directory.set_sync_serial(SYNC_SERIAL);
    CHECK(header.sync_serial == SYNC_SERIAL);
    CHECK(footer.sync_serial == SYNC_SERIAL);
  }

  SECTION("mark_clean clears the flag a directory change sets")
  {
    directory.init_segment(0, nullptr);
    REQUIRE(header.dirty == 1);

    directory.mark_clean();
    CHECK(header.dirty == 0);
  }
}

/// The most buckets a segment holds while its entry offsets still fit the 16-bit links.
constexpr off_t MAX_SEGMENT_BUCKETS = (1 << 16) / DIR_DEPTH;

struct GeometryCase {
  char const *description;   ///< What the case exercises.
  off_t       total_buckets; ///< Buckets the stripe asks the directory for.
  int         segments;      ///< Segments the directory splits them into.
  off_t       buckets;       ///< Buckets per segment.
};

TEST_CASE("set_geometry splits the buckets evenly over as few segments as fit the links")
{
  auto const test = GENERATE(values<GeometryCase>({
    {"a single bucket",                   1,                           1, 1                              },
    {"exactly one full segment",          MAX_SEGMENT_BUCKETS,         1, MAX_SEGMENT_BUCKETS            },
    {"one bucket past a full segment",    MAX_SEGMENT_BUCKETS + 1,     2, MAX_SEGMENT_BUCKETS / 2 + 1    },
    {"three full segments",               3 * MAX_SEGMENT_BUCKETS,     3, MAX_SEGMENT_BUCKETS            },
    {"a count the segments don't divide", 2 * MAX_SEGMENT_BUCKETS + 1, 3, 2 * MAX_SEGMENT_BUCKETS / 3 + 1},
  }));
  CAPTURE(test.description, test.total_buckets);

  Directory directory;
  directory.set_geometry(test.total_buckets);

  CHECK(directory.segments() == test.segments);
  CHECK(directory.buckets() == test.buckets);
  CHECK(directory.buckets() <= MAX_SEGMENT_BUCKETS);
  CHECK(directory.segments() * directory.buckets() >= test.total_buckets);
}
