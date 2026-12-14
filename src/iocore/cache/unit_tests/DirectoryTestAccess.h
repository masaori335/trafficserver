/** @file

  Writable access to the Directory internals that only its own members may write.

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

#pragma once

#include "../P_CacheDir.h"

/// Lets a test put a directory into states no Directory member produces, such as a cursor anywhere or a corrupt chain.
struct DirectoryTestAccess {
  static StripeHeaderFooter *
  header(Directory &directory)
  {
    return directory._writable_header();
  }

  static Dir *
  segment(Directory &directory, int s)
  {
    return directory._writable_segment(s);
  }

  static Dir *
  entry(Directory &directory, int64_t i)
  {
    return directory._writable_entry(i);
  }
};
