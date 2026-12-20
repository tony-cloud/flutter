# Copyright 2026 The Flutter Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import os
import re
import sys


def valid_path(path):
  return (
      os.path.normpath(path) == path and
      re.fullmatch(
          r'/(?:[A-Za-z0-9+._-]+/)*[A-Za-z0-9+._-]+\.app/'
          r'Contents/Developer/Toolchains/XcodeDefault\.xctoolchain/usr/bin/ld', path
      ) is not None
  )


if __name__ == '__main__':
  path = sys.argv[1]
  if not valid_path(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
    sys.exit('ios_device_linker requires an absolute path to an executable Xcode linker.')
