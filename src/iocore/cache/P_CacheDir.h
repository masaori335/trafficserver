/** @file

  A brief file description

  @par License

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

#pragma once

#include "P_CacheHttp.h"
#include "iocore/cache/CacheDefs.h"
#include "iocore/eventsystem/Continuation.h"
#include "iocore/aio/AIO.h"
#include "tscore/Version.h"
#include "tscore/hugepages.h"

#include <ts/ats_probe.h>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <utility>

class Stripe;
class StripeSM;
struct InterimCacheVol;
struct CacheVC;
class CacheEvacuateDocVC;

/*
  Directory layout
*/

// Constants

#define DIR_TAG_WIDTH         12
#define DIR_MASK_TAG(_t)      ((_t) & ((1 << DIR_TAG_WIDTH) - 1))
#define SIZEOF_DIR            10
#define ESTIMATED_OBJECT_SIZE 8000

#define MAX_DIR_SEGMENTS        (32 * (1 << 16))
#define DIR_DEPTH               4
#define MAX_ENTRIES_PER_SEGMENT (1 << 16)
#define MAX_BUCKETS_PER_SEGMENT (MAX_ENTRIES_PER_SEGMENT / DIR_DEPTH)
#define DIR_SIZE_WIDTH          6
#define DIR_BLOCK_SIZES         4
#define DIR_BLOCK_SHIFT(_i)     (3 * (_i))
#define DIR_BLOCK_SIZE(_i)      (CACHE_BLOCK_SIZE << DIR_BLOCK_SHIFT(_i))
#define DIR_SIZE_WITH_BLOCK(_i) ((1 << DIR_SIZE_WIDTH) * DIR_BLOCK_SIZE(_i))
#define DIR_OFFSET_BITS         40
#define DIR_OFFSET_MAX          ((((off_t)1) << DIR_OFFSET_BITS) - 1)

#define DO_NOT_REMOVE_THIS 0

// Debugging Options

// #define DO_CHECK_DIR_FAST
// #define DO_CHECK_DIR

// Macros

#ifdef DO_CHECK_DIR
#define CHECK_DIR(_d) ink_assert(_d->check())
#else
#define CHECK_DIR(_d) ((void)0)
#endif

#define dir_assign(_e, _x)   \
  do {                       \
    (_e)->w[0] = (_x)->w[0]; \
    (_e)->w[1] = (_x)->w[1]; \
    (_e)->w[2] = (_x)->w[2]; \
    (_e)->w[3] = (_x)->w[3]; \
    (_e)->w[4] = (_x)->w[4]; \
  } while (0)
#define dir_assign_data(_e, _x)         \
  do {                                  \
    unsigned short next = dir_next(_e); \
    dir_assign(_e, _x);                 \
    dir_set_next(_e, next);             \
  } while (0)
#define dir_is_empty(_e) (!dir_offset(_e))
#define dir_clear(_e) \
  do {                \
    (_e)->w[0] = 0;   \
    (_e)->w[1] = 0;   \
    (_e)->w[2] = 0;   \
    (_e)->w[3] = 0;   \
    (_e)->w[4] = 0;   \
  } while (0)
#define dir_clean(_e) dir_set_offset(_e, 0)

// OpenDir

#define OPEN_DIR_BUCKETS 256

struct EvacuationBlock;

// Cache Directory

// INTERNAL: do not access these members directly, use the
// accessors below (e.g. dir_offset, dir_set_offset).
// These structures are stored in memory 2 byte aligned.
// The accessors prevent unaligned memory access which
// is often either less efficient or unsupported depending
// on the processor.
struct Dir {
#if DO_NOT_REMOVE_THIS
  // THE BIT-FIELD INTERPRETATION OF THIS STRUCT WHICH HAS TO
  // USE MACROS TO PREVENT UNALIGNED LOADS
  // bits are numbered from lowest in u16 to highest
  // always index as u16 to avoid byte order issues
  unsigned int offset      : 24; // (0,1:0-7) 16M * 512 = 8GB
  unsigned int big         : 2;  // (1:8-9) 512 << (3 * big)
  unsigned int size        : 6;  // (1:10-15) 6**2 = 64, 64*512 = 32768 .. 64*256=16MB
  unsigned int tag         : 12; // (2:0-11) 2048 / 8 entries/bucket = .4%
  unsigned int phase       : 1;  // (2:12)
  unsigned int head        : 1;  // (2:13) first segment in a document
  unsigned int pinned      : 1;  // (2:14)
  unsigned int token       : 1;  // (2:15)
  unsigned int next        : 16; // (3)
  unsigned int offset_high : 16; // 8GB * 65k = 0.5PB (4)
#else
  uint16_t w[5];
  Dir() { dir_clear(this); }
#endif
};

#define dir_offset(_e) \
  ((int64_t)(((uint64_t)(_e)->w[0]) | (((uint64_t)((_e)->w[1] & 0xFF)) << 16) | (((uint64_t)(_e)->w[4]) << 24)))
#define dir_set_offset(_e, _o)                                              \
  do {                                                                      \
    (_e)->w[0] = (uint16_t)_o;                                              \
    (_e)->w[1] = (uint16_t)((((_o) >> 16) & 0xFF) | ((_e)->w[1] & 0xFF00)); \
    (_e)->w[4] = (uint16_t)((_o) >> 24);                                    \
  } while (0)
#define dir_bit(_e, _w, _b)         ((uint32_t)(((_e)->w[_w] >> (_b)) & 1))
#define dir_set_bit(_e, _w, _b, _v) (_e)->w[_w] = (uint16_t)(((_e)->w[_w] & ~(1 << (_b))) | (((_v) ? 1 : 0) << (_b)))
#define dir_big(_e)                 ((uint32_t)((((_e)->w[1]) >> 8) & 0x3))
#define dir_set_big(_e, _v)         (_e)->w[1] = (uint16_t)(((_e)->w[1] & 0xFCFF) | (((uint16_t)(_v)) & 0x3) << 8)
#define dir_size(_e)                ((uint32_t)(((_e)->w[1]) >> 10))
#define dir_set_size(_e, _v)        (_e)->w[1] = (uint16_t)(((_e)->w[1] & ((1 << 10) - 1)) | ((_v) << 10))
#define dir_set_approx_size(_e, _s)                     \
  do {                                                  \
    if ((_s) <= DIR_SIZE_WITH_BLOCK(0)) {               \
      dir_set_big(_e, 0);                               \
      dir_set_size(_e, ((_s) - 1) / DIR_BLOCK_SIZE(0)); \
    } else if ((_s) <= DIR_SIZE_WITH_BLOCK(1)) {        \
      dir_set_big(_e, 1);                               \
      dir_set_size(_e, ((_s) - 1) / DIR_BLOCK_SIZE(1)); \
    } else if ((_s) <= DIR_SIZE_WITH_BLOCK(2)) {        \
      dir_set_big(_e, 2);                               \
      dir_set_size(_e, ((_s) - 1) / DIR_BLOCK_SIZE(2)); \
    } else {                                            \
      dir_set_big(_e, 3);                               \
      dir_set_size(_e, ((_s) - 1) / DIR_BLOCK_SIZE(3)); \
    }                                                   \
  } while (0)
#define dir_approx_size(_e) ((dir_size(_e) + 1) * DIR_BLOCK_SIZE(dir_big(_e)))
#define round_to_approx_dir_size(_s)      \
  (_s <= DIR_SIZE_WITH_BLOCK(0) ?         \
     ROUND_TO(_s, DIR_BLOCK_SIZE(0)) :    \
     (_s <= DIR_SIZE_WITH_BLOCK(1) ?      \
        ROUND_TO(_s, DIR_BLOCK_SIZE(1)) : \
        (_s <= DIR_SIZE_WITH_BLOCK(2) ? ROUND_TO(_s, DIR_BLOCK_SIZE(2)) : ROUND_TO(_s, DIR_BLOCK_SIZE(3)))))
#define dir_tag(_e) ((uint32_t)((_e)->w[2] & ((1 << DIR_TAG_WIDTH) - 1)))
#define dir_set_tag(_e, _t) \
  (_e)->w[2] = (uint16_t)(((_e)->w[2] & ~((1 << DIR_TAG_WIDTH) - 1)) | ((_t) & ((1 << DIR_TAG_WIDTH) - 1)))
#define dir_phase(_e)          dir_bit(_e, 2, 12)
#define dir_set_phase(_e, _v)  dir_set_bit(_e, 2, 12, _v)
#define dir_head(_e)           dir_bit(_e, 2, 13)
#define dir_set_head(_e, _v)   dir_set_bit(_e, 2, 13, _v)
#define dir_pinned(_e)         dir_bit(_e, 2, 14)
#define dir_set_pinned(_e, _v) dir_set_bit(_e, 2, 14, _v)
// Bit 2:15 is unused.
#define dir_next(_e)         (_e)->w[3]
#define dir_set_next(_e, _o) (_e)->w[3] = (uint16_t)(_o)
#define dir_prev(_e)         (_e)->w[2]
#define dir_set_prev(_e, _o) (_e)->w[2] = (uint16_t)(_o)

// INKqa11166 - Cache can not store 2 HTTP alternates simultaneously.
// To allow this, move the vector from the CacheVC to the OpenDirEntry.
// Each CacheVC now maintains a pointer to this vector. Adding/Deleting
// alternates from this vector is done under the StripeSM::lock. The alternate
// is deleted/inserted into the vector just before writing the vector disk
// (CacheVC::updateVector).
LINK_FORWARD_DECLARATION(CacheVC, opendir_link) // forward declaration
struct OpenDirEntry {
  DLL<CacheVC, Link_CacheVC_opendir_link> writers; // list of all the current writers
  CacheHTTPInfoVector                     vector;  // Vector for the http document. Each writer
                                                   // maintains a pointer to this vector and
                                                   // writes it down to disk.
  CacheKey single_doc_key;                         // Key for the resident alternate.
  Dir      single_doc_dir;                         // Directory for the resident alternate
  Dir      first_dir;                              // Dir for the vector. If empty, a new dir is
                                                   // inserted, otherwise this dir is overwritten
  uint16_t num_writers;                            // num of current writers
  uint16_t max_writers;                            // max number of simultaneous writers allowed
  bool     dont_update_directory;                  // if set, the first_dir is not updated.
  bool     move_resident_alt;                      // if set, single_doc_dir is inserted.
  bool     reading_vec;                            // somebody is currently reading the vector
  bool     writing_vec;                            // somebody is currently writing the vector

  LINK(OpenDirEntry, link);

  bool
  has_multiple_writers()
  {
    return num_writers > 1;
  }
};

struct OpenDir {
  DLL<OpenDirEntry> bucket[OPEN_DIR_BUCKETS];

  int           open_write(CacheVC *c, int allow_if_writers, int max_writers);
  int           close_write(CacheVC *c);
  OpenDirEntry *open_read(const CryptoHash *key) const;
};

struct CacheSync : public Continuation {
  int         stripe_index = 0;
  char       *buf          = nullptr;
  size_t      buflen       = 0;
  bool        buf_huge     = false;
  off_t       writepos     = 0;
  AIOCallback io;
  Event      *trigger    = nullptr;
  ink_hrtime  start_time = 0;

  std::vector<int> stripe_indices;
  int              current_index{0};

  int  mainEvent(int event, Event *e);
  void aio_write(int fd, char *b, int n, off_t o);

  CacheSync() : Continuation(new_ProxyMutex()) { SET_HANDLER(&CacheSync::mainEvent); }

  ~CacheSync()
  {
    if (buf) {
      if (buf_huge) {
        ats_free_hugepage(buf, buflen);
      } else {
        ats_free(buf);
      }
    }
  }
};

struct StripeHeaderFooter {
  unsigned int      magic;
  ts::VersionNumber version;
  time_t            create_time;
  off_t             write_pos;
  off_t             last_write_pos;
  off_t             agg_pos;
  uint32_t          generation; // token generation (vary), this cannot be 0
  uint32_t          phase;
  uint32_t          cycle;
  uint32_t          sync_serial;
  uint32_t          write_serial;
  uint32_t          dirty;
  uint32_t          sector_size;
  uint32_t          unused; // pad out to 8 byte boundary
  uint16_t          freelist[1];
};

class Directory
{
public:
  Directory() = default;
  ~Directory();
  Directory(const Directory &)            = delete;
  Directory &operator=(const Directory &) = delete;

  /** Splits @a total_buckets evenly into as few segments as keep every entry of a segment within reach of the 16-bit
   * links that chain them. Only before allocate(), which lays the bytes out by this geometry.
   */
  void  set_geometry(off_t total_buckets);
  int   segments() const;
  off_t buckets() const; ///< Buckets per segment.

  /** Backs the directory with @a size bytes, laid out as the header, the entries from offset @a header_size on, and
   * the footer in the last @a footer_size bytes. Called at most once.
   *
   * The bytes come from the shared memory segment named @a shm_key when one can be attached, so a restart can reuse the
   * previous process's directory; otherwise from private memory.
   */
  void allocate(const char *shm_key, std::size_t size, int header_size, int footer_size);

  /// The directory as laid out on disk, header through footer: the I/O buffer, and the address CacheShm tracks it by.
  const char *get_raw_dir() const;
  char       *get_raw_dir();

  /// The stripe's write cursor, serials and per-segment free lists, as stored at the start of the directory.
  const StripeHeaderFooter *get_header() const;

  /// The trailer stored after the entries; it repeats the header's magic and sync serial.
  const StripeHeaderFooter *get_footer() const;

  // Outside Directory, the header and footer are written only through these, and by the disk reads into get_raw_dir()
  // that load them.

  /// Empties every segment and starts a new header and footer with the write cursor at @a start, for @a sector_size.
  void reset(off_t start, std::uint32_t sector_size);
  /// Marks the @a len bytes past the write cursor as the aggregate write in flight.
  void begin_agg_write(off_t len);
  /// Moves the write cursor past the @a len bytes of the aggregate write just completed, and bumps the write serial.
  void finish_agg_write(off_t len);
  /// Starts the next pass over the stripe from @a start, in the opposite phase.
  void wrap(off_t start);
  /// Stamps @a serial on both the header and the footer, for the directory copy that is written next.
  void set_sync_serial(std::uint32_t serial);
  /// Records that the directory is about to be copied for a sync, so CacheSync skips it until it changes again.
  void mark_clean();

  /* Total number of dir entries.
   */
  int entries() const;

  /* Returns the first dir in segment @a s.
   */
  const Dir *get_segment(int s) const;

  /* Returns entry @a i, counting across all segments.
   */
  const Dir *get_entry(int64_t i) const;

  /* Longest chain a bucket can legitimately hold.
   *
   * init_segment() frees rows 1..DIR_DEPTH-1 of every bucket onto the segment free list and never row 0, so one
   * chain holds at most every free entry of the segment plus its own head. Past it the chain is corrupt, though not
   * necessarily looping: a link into another bucket's row 0 stays acyclic, so repairs confirm with bucket_loop_fix().
   */
  int max_bucket_depth() const;

  int probe(const CacheKey *, const StripeSM *, Dir *, const Dir **) const;
  int insert(const CacheKey *key, StripeSM *stripe, const Dir *to_part);
  int overwrite(const CacheKey *key, StripeSM *stripe, const Dir *to_part, const Dir *overwrite, bool must_overwrite = true);
  int remove(const CacheKey *key, StripeSM *stripe, const Dir *del);
  int check() const;
  /// check() for one segment, so a caller already walking segments need not stream the whole directory a second time.
  int      check_segment(int s) const;
  void     cleanup(StripeSM *stripe);
  void     clear_range(off_t start, off_t end, StripeSM *stripe);
  uint64_t entries_used();
  int      bucket_length(const Dir *b, int s) const;
  int      freelist_length(int s);
  void     clean_segment(int s, StripeSM *stripe);
  /// @a stripe owns the used-entry gauges to debit; null when the caller is itself counting for them.
  void init_segment(int s, Stripe *stripe);
  int  bucket_loop_fix(const Dir *start_dir, int s, Stripe *stripe);

  /* Whether every non-head row of segment @a s is on at most one list, a bucket chain or the free list, with no list
   * looping, leaving the segment or linking to a head row.
   *
   * Cleanup depends on this. A bucket chain that runs into the free list is acyclic, so the bounded walks never trip,
   * yet deleting those entries pushes them back onto the same free list and loops it.
   */
  bool segment_links_valid(int s) const;
  /// Wipes every segment that fails segment_links_valid() or has an entry with an offset above @a max_offset, the offset
  /// of the last block of the stripe. Returns how many. Recovery only, like clear_range().
  int clear_corrupt_segments(off_t max_offset);

private:
  int                 _segments{0};
  off_t               _buckets{0};
  char               *_raw_dir{nullptr};
  std::size_t         _raw_dir_size{0};
  bool                _raw_dir_huge{false}; ///< Whether @c _raw_dir came from the hugepage allocator, which frees differently.
  Dir                *_dir{nullptr};        ///< The first entry of the first segment, just past the header in @c _raw_dir.
  StripeHeaderFooter *_header{nullptr};
  StripeHeaderFooter *_footer{nullptr};

  // Named apart from the get_ accessors: a private overload would win overload resolution for every non-const
  // caller, readers included, and then fail the access check.
  StripeHeaderFooter *_writable_header();
  StripeHeaderFooter *_writable_footer();
  Dir                *_writable_segment(int s);
  Dir                *_writable_entry(int64_t i);

  /// Lets the unit tests set up states that no member produces; see unit_tests/DirectoryTestAccess.h.
  friend struct DirectoryTestAccess;

  bool _segment_offsets_valid(int s, off_t max_offset) const;
  void _clean_bucket(Dir *b, int s, StripeSM *stripe);
  void _free_entry(Dir *e, int s);
  Dir *_delete_entry(Dir *e, Dir *p, int s);
  void _freelist_clean(int s, StripeSM *stripe);
  Dir *_freelist_pop(int s, StripeSM *stripe);
  void _unlink_from_freelist(Dir *e, int s);
  /// Counted over the segment's rows: the chains are corrupt wherever this is used.
  int _segment_entries_used(int s) const;
};

// Global Functions

int  dir_lookaside_probe(const CacheKey *key, StripeSM *stripe, Dir *result, EvacuationBlock **eblock);
int  dir_lookaside_insert(const EvacuationBlock *b, StripeSM *stripe, const Dir *to);
int  dir_lookaside_fixup(const CacheKey *key, StripeSM *stripe);
void dir_lookaside_cleanup(StripeSM *stripe);
void dir_lookaside_remove(const CacheKey *key, StripeSM *stripe);
void dir_sync_init();
void sync_cache_dir_on_shutdown();

// Inline Functions

// Each of the segment-walking helpers below comes as a const/non-const pair so that a reader holding a const Dir *
// cannot silently launder it into a writable one. The non-const overload delegates and casts back, which is safe
// because its argument was writable to begin with.

inline const Dir *
dir_in_seg(const Dir *s, int64_t i)
{
  return reinterpret_cast<const Dir *>(reinterpret_cast<const char *>(s) + (SIZEOF_DIR * i));
}

inline Dir *
dir_in_seg(Dir *s, int64_t i)
{
  return const_cast<Dir *>(dir_in_seg(static_cast<const Dir *>(s), i));
}

inline bool
dir_compare_tag(const Dir *e, const CacheKey *key)
{
  return (dir_tag(e) == DIR_MASK_TAG(key->slice32(2)));
}

inline const Dir *
dir_from_offset(int64_t i, const Dir *seg)
{
#if DIR_DEPTH < 5
  if (!i) {
    return nullptr;
  }
  return dir_in_seg(seg, i);
#else
  i = i + ((i - 1) / (DIR_DEPTH - 1));
  return dir_in_seg(seg, i);
#endif
}

inline Dir *
dir_from_offset(int64_t i, Dir *seg)
{
  return const_cast<Dir *>(dir_from_offset(i, static_cast<const Dir *>(seg)));
}

inline const Dir *
next_dir(const Dir *d, const Dir *seg)
{
  int i = dir_next(d);
  return dir_from_offset(i, seg);
}

inline Dir *
next_dir(Dir *d, Dir *seg)
{
  return const_cast<Dir *>(next_dir(static_cast<const Dir *>(d), static_cast<const Dir *>(seg)));
}

inline int64_t
dir_to_offset(const Dir *d, const Dir *seg)
{
#if DIR_DEPTH < 5
  return (reinterpret_cast<const char *>(d) - reinterpret_cast<const char *>(seg)) / SIZEOF_DIR;
#else
  int64_t i = static_cast<int64_t>((reinterpret_cast<const char *>(d) - reinterpret_cast<const char *>(seg)) / SIZEOF_DIR);
  i         = i - (i / DIR_DEPTH);
  return i;
#endif
}

inline const Dir *
dir_bucket(int64_t b, const Dir *seg)
{
  return dir_in_seg(seg, b * DIR_DEPTH);
}

inline Dir *
dir_bucket(int64_t b, Dir *seg)
{
  return const_cast<Dir *>(dir_bucket(b, static_cast<const Dir *>(seg)));
}

inline const Dir *
dir_bucket_row(const Dir *b, int64_t i)
{
  return dir_in_seg(b, i);
}

inline Dir *
dir_bucket_row(Dir *b, int64_t i)
{
  return const_cast<Dir *>(dir_bucket_row(static_cast<const Dir *>(b), i));
}

inline int
Directory::segments() const
{
  return this->_segments;
}

inline off_t
Directory::buckets() const
{
  return this->_buckets;
}

inline int
Directory::entries() const
{
  return this->_buckets * DIR_DEPTH * this->_segments;
}

inline const char *
Directory::get_raw_dir() const
{
  return this->_raw_dir;
}

inline char *
Directory::get_raw_dir()
{
  return this->_raw_dir;
}

inline const StripeHeaderFooter *
Directory::get_header() const
{
  return this->_header;
}

inline StripeHeaderFooter *
Directory::_writable_header()
{
  return this->_header;
}

inline const StripeHeaderFooter *
Directory::get_footer() const
{
  return this->_footer;
}

inline StripeHeaderFooter *
Directory::_writable_footer()
{
  return this->_footer;
}

inline const Dir *
Directory::get_segment(int s) const
{
  return reinterpret_cast<const Dir *>((reinterpret_cast<const char *>(this->_dir)) +
                                       (s * this->_buckets) * DIR_DEPTH * SIZEOF_DIR);
}

inline Dir *
Directory::_writable_segment(int s)
{
  return const_cast<Dir *>(std::as_const(*this).get_segment(s));
}

inline const Dir *
Directory::get_entry(int64_t i) const
{
  return dir_in_seg(static_cast<const Dir *>(this->_dir), i);
}

inline Dir *
Directory::_writable_entry(int64_t i)
{
  return const_cast<Dir *>(std::as_const(*this).get_entry(i));
}

inline int
Directory::max_bucket_depth() const
{
  return (DIR_DEPTH - 1) * this->_buckets + 1;
}

inline void
Directory::_unlink_from_freelist(Dir *e, int s)
{
  Dir *seg = this->_writable_segment(s);
  Dir *p   = dir_from_offset(dir_prev(e), seg);
  if (p) {
    dir_set_next(p, dir_next(e));
  } else {
    this->_writable_header()->freelist[s] = dir_next(e);
  }
  Dir *n = dir_from_offset(dir_next(e), seg);
  if (n) {
    dir_set_prev(n, dir_prev(e));
  }
}

inline Dir *
Directory::_delete_entry(Dir *e, Dir *p, int s)
{
  Dir *seg                        = this->_writable_segment(s);
  int  no                         = dir_next(e);
  this->_writable_header()->dirty = 1;
  if (p) {
    unsigned int fo = this->get_header()->freelist[s];
    unsigned int eo = dir_to_offset(e, seg);
    dir_clear(e);
    dir_set_next(p, no);
    dir_set_next(e, fo);
    if (fo) {
      dir_set_prev(dir_from_offset(fo, seg), eo);
    }
    this->_writable_header()->freelist[s] = eo;
  } else {
    Dir *n = next_dir(e, seg);
    if (n) {
      // "Shuffle" here means that we're copying the second entry's data to the head entry's location, and removing the second entry
      // - because the head entry can't be moved.
      ATS_PROBE3(cache_dir_shuffle, s, dir_to_offset(e, seg), dir_to_offset(n, seg));
      dir_assign(e, n);
      this->_delete_entry(n, e, s);
      return e;
    } else {
      dir_clear(e);
      return nullptr;
    }
  }
  return dir_from_offset(no, seg);
}
