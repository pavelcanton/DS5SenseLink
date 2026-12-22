"""Stdlib-only legal notice, OSS license, and third-party attribution loader & builder.

Designed as a zero-heavy-import module (pure Python stdlib only — no aiohttp,
pydantic, or doctor imports) so CLI startup remains fast while standalone
DS5SenseLink.exe builds, source checkouts, CLI commands, and Web UI endpoints
all serve complete, consistent LICENSE, Apache-2.0 NOTICE, and
THIRD_PARTY_LICENSES.txt documents.
"""

from __future__ import annotations

import contextlib
import importlib.metadata
import json
import os
import pathlib
import re
import stat
import sys
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

LEGAL_DOCUMENT_NAMES: tuple[str, ...] = ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt")

_MAX_LEGAL_FILE_BYTES: int = 4 * 1024 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_IO_REPARSE_TAG_NAME_SURROGATE: int = 0x20000000
_LICENSE_FILE_TOKENS: tuple[str, ...] = ("license", "licence", "notice", "copying", "authors")

FALLBACK_LOCKED_PACKAGES: tuple[str, ...] = (
    "aiohappyeyeballs",
    "aiohttp",
    "aiosignal",
    "annotated-types",
    "attrs",
    "frozenlist",
    "idna",
    "multidict",
    "propcache",
    "pydantic",
    "pydantic-core",
    "typing-extensions",
    "typing-inspection",
    "yarl",
)

PROJECT_LICENSE_TEXT: str = """MIT License

Copyright (c) 2026 DualSense Bridge Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE."""

_APACHE_2_0_FULL_TEXT: str = """                                 Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated into the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, or indemnity
      obligations and/or other liability obligations and/or rights consistent
      with this License. However, in accepting such obligations, You may act
      only on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability."""

LIBFFI_MIT_LICENSE_TEXT: str = """libffi (libffi-8.dll) — MIT License:
libffi - Copyright (c) 1996-2026 Anthony Green, Red Hat, Inc. and others.
See source files for more information.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""

MIMALLOC_MIT_LICENSE_TEXT: str = """mimalloc (embedded in CPython 3.13 python313.dll) — MIT License:
Copyright (c) 2018-2025 Microsoft Corporation, Daan Leijen

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE."""

HACL_STAR_LICENSE_TEXT: str = (
    "HACL* Cryptographic Primitives (embedded in CPython 3.13) — Apache License, Version 2.0:\n"
    "Copyright (c) INRIA, Microsoft Corporation, Cryspen, and HACL* Contributors.\n"
    "Licensed under the Apache License, Version 2.0 (see full Apache License 2.0 text below)."
)

OPENSSL_LICENSE_TEXT: str = (
    "OpenSSL (libcrypto-3-x64.dll / libssl-3-x64.dll) — Apache License, Version 2.0:\n"
    "Copyright 1998-2026 The OpenSSL Authors. All Rights Reserved.\n\n"
    "Licensed under the Apache License 2.0 (the \"License\").  You may not use\n"
    "this file except in compliance with the License.  You can obtain a copy\n"
    "in the file LICENSE in the source distribution or at\n"
    "https://www.openssl.org/source/license.html\n\n"
    + _APACHE_2_0_FULL_TEXT
)

LIBMPDEC_LICENSE_TEXT: str = """libmpdec (_decimal.pyd) — BSD-2-Clause License:
Copyright (c) 2008-2020 Stefan Krah. All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this
list of conditions and the following disclaimer in the documentation and/or other
materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT,
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE."""

ZLIB_LICENSE_TEXT: str = """zlib / foldhash — zlib License:
Copyright (C) 1995-2026 Jean-loup Gailly and Mark Adler (zlib)
Copyright (c) Orson Peters (foldhash crate inside _pydantic_core)

This software is provided 'as-is', without any express or implied
warranty.  In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not
   claim that you wrote the original software. If you use this software
   in a product, an acknowledgment in the product documentation would be
   appreciated but is not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution."""

LIBLZMA_LICENSE_TEXT: str = (
    "XZ Utils / liblzma (_lzma.pyd) — BSD Zero Clause License (0BSD) / Public Domain:\n"
    "Copyright (C) The XZ Utils Authors and Contributors (Lasse Collin, Igor Pavlov).\n"
    "Permission to use, copy, modify, and/or distribute this software for any\n"
    "purpose with or without fee is hereby granted.\n\n"
    'THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH\n'
    "REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY\n"
    "AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,\n"
    "INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES OR ANY\n"
    "DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN\n"
    "ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN\n"
    "CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE."
)

UNICODE_3_0_LICENSE_TEXT: str = (
    "UNICODE LICENSE V3 (Unicode-3.0) — ICU4X Rust Crates "
    "(icu_normalizer et al. in _pydantic_core):\n"
    "Copyright © 1991-2026 Unicode, Inc. All rights reserved.\n"
    "Copyright © The ICU4X Project Developers.\n\n"
    "COPYRIGHT AND PERMISSION NOTICE\n\n"
    "Copyright © 1991-2026 Unicode, Inc.\n\n"
    "NOTICE TO USER: Carefully read the following legal agreement. BY\n"
    "DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR\n"
    "SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE\n"
    "TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT\n"
    "DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a\n"
    'copy of data files and any associated documentation (the "Data Files") or\n'
    'software and any associated documentation (the "Software") to deal in the\n'
    "Data Files or Software without restriction, including without limitation\n"
    "the rights to use, copy, modify, merge, publish, distribute, and/or sell\n"
    "copies of the Data Files or Software, and to permit persons to whom the\n"
    "Data Files or Software are furnished to do so, provided that either\n"
    "(a) this copyright and permission notice appear with all copies of the\n"
    "Data Files or Software, or\n"
    "(b) this copyright and permission notice appear in associated\n"
    "Documentation.\n\n"
    'THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY\n'
    "KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF\n"
    "MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF\n"
    "THIRD PARTY RIGHTS.\n\n"
    "IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE\n"
    "BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,\n"
    "OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,\n"
    "WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,\n"
    "ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA\n"
    "FILES OR SOFTWARE.\n\n"
    "Except as contained in this notice, the name of a copyright holder shall\n"
    "not be used in advertising or otherwise to promote the sale, use or other\n"
    "dealings in these Data Files or Software without prior written\n"
    "authorization of the copyright holder."
)

MICROSOFT_VCRT_NOTICE_TEXT: str = (
    "Microsoft Visual C++ Redistributable Runtime DLLs "
    "(Proprietary Distributable Code):\n"
    "Copyright (c) Microsoft Corporation. All rights reserved.\n\n"
    "Standalone Windows builds of DS5SenseLink bundle Microsoft Visual C++ Runtime\n"
    "DLLs (VCRUNTIME140.dll, VCRUNTIME140_1.dll) as Microsoft Distributable Code\n"
    "required by the embedded CPython 3.13 Windows runtime. Windows 10/11 OS\n"
    "Universal CRT libraries (ucrtbase.dll and api-ms-win-*.dll) are provided by\n"
    "the operating system and are excluded from the standalone bundle.\n\n"
    "These Microsoft runtime binaries are NOT covered by the MIT License. They are\n"
    "redistributed subject to the Microsoft Software License Terms for Microsoft\n"
    'Visual Studio Distributable Code (as also set forth under "Additional\n'
    'Conditions for this Windows binary build" in CPython\'s LICENSE.txt):\n'
    "- Do not alter any copyright, trademark, or patent notice in Microsoft's\n"
    "  Distributable Code.\n"
    "- Do not use Microsoft's trademarks in program names or in a way that suggests\n"
    "  programs come from or are endorsed by Microsoft.\n"
    "- Do not distribute Microsoft's Distributable Code to run on a platform other\n"
    "  than Microsoft operating systems, run-time technologies, or application\n"
    "  platforms.\n"
    "- Do not include Microsoft's Distributable Code in malicious, deceptive, or\n"
    "  unlawful programs."
)

_FALLBACK_PYDANTIC_CORE_CRATES: tuple[tuple[str, str, str], ...] = (
    ("aho-corasick", "1.1.3", "Unlicense OR MIT"),
    ("base64", "0.23.1", "MIT OR Apache-2.0"),
    ("foldhash", "0.2.0", "Zlib"),
    ("hashbrown", "0.17.1", "MIT OR Apache-2.0"),
    ("hex", "0.4.3", "MIT OR Apache-2.0"),
    ("icu_collections", "1.5.0", "Unicode-3.0"),
    ("icu_locid", "1.5.0", "Unicode-3.0"),
    ("icu_locid_transform", "1.5.0", "Unicode-3.0"),
    ("icu_normalizer", "1.5.0", "Unicode-3.0"),
    ("icu_properties", "1.5.1", "Unicode-3.0"),
    ("icu_provider", "1.5.0", "Unicode-3.0"),
    ("idna", "1.1.0", "MIT OR Apache-2.0"),
    ("indexmap", "2.14.0", "Apache-2.0 OR MIT"),
    ("jiter", "0.19.0", "MIT"),
    ("lexical-parse-float", "1.0.6", "MIT OR Apache-2.0"),
    ("litemap", "0.7.3", "Unicode-3.0"),
    ("lru", "0.18.5", "MIT"),
    ("memchr", "2.7.4", "Unlicense OR MIT"),
    ("num-bigint", "0.4.6", "MIT OR Apache-2.0"),
    ("num-integer", "0.1.46", "MIT OR Apache-2.0"),
    ("once_cell", "1.21.3", "MIT OR Apache-2.0"),
    ("percent-encoding", "2.3.2", "MIT OR Apache-2.0"),
    ("pyo3", "0.30.1", "MIT OR Apache-2.0"),
    ("pyo3-ffi", "0.30.1", "MIT OR Apache-2.0"),
    ("regex", "1.13.1", "MIT OR Apache-2.0"),
    ("regex-automata", "0.4.18", "MIT OR Apache-2.0"),
    ("regex-syntax", "0.8.11", "MIT OR Apache-2.0"),
    ("serde", "1.0.229", "MIT OR Apache-2.0"),
    ("serde_json", "1.0.151", "MIT OR Apache-2.0"),
    ("smallvec", "1.16.2", "MIT OR Apache-2.0"),
    ("speedate", "0.18.0", "MIT"),
    ("tinystr", "0.7.6", "Unicode-3.0"),
    ("unicode-ident", "1.0.12", "(MIT OR Apache-2.0) AND Unicode-DFS-2016"),
    ("url", "2.5.8", "MIT OR Apache-2.0"),
    ("uuid", "1.23.4", "Apache-2.0 OR MIT"),
    ("writeable", "0.5.5", "Unicode-3.0"),
    ("yoke", "0.7.4", "Unicode-3.0"),
    ("zerofrom", "0.1.4", "Unicode-3.0"),
    ("zerovec", "0.10.4", "Unicode-3.0"),
)


def _is_symlink_or_junction(path: pathlib.Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if bool(isjunction(path)):
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if stat.S_ISLNK(int(getattr(st, "st_mode", 0) or 0)):
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if reparse_tag != 0:
        return bool(reparse_tag & _IO_REPARSE_TAG_NAME_SURROGATE)
    return bool(int(getattr(st, "st_file_attributes", 0) or 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _safe_read_bounded_text(path: pathlib.Path) -> str | None:
    if _is_symlink_or_junction(path) or _is_symlink_or_junction(path.parent):
        return None
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
        if size <= 0 or size > _MAX_LEGAL_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _default_search_roots() -> list[pathlib.Path]:
    roots: list[pathlib.Path] = []
    if bool(getattr(sys, "frozen", False)):
        meipass = getattr(sys, "_MEIPASS", None)
        if isinstance(meipass, (str, os.PathLike)):
            raw = os.fspath(meipass)
            if isinstance(raw, str) and raw.strip():
                cand = pathlib.Path(raw.strip())
                if cand.is_absolute():
                    roots.append(cand)
        exe_raw = getattr(sys, "executable", "")
        if isinstance(exe_raw, str) and exe_raw.strip():
            with contextlib.suppress(OSError):
                roots.append(pathlib.Path(exe_raw).resolve().parent)
    with contextlib.suppress(IndexError, OSError):
        repo_root = pathlib.Path(__file__).resolve().parents[2]
        roots.append(repo_root)
        roots.append(repo_root / "dist")
        roots.append(repo_root / "build" / "dualsense_bridge" / "licenses")
    deduped: list[pathlib.Path] = []
    seen: set[str] = set()
    for root in roots:
        key = str(root).casefold()
        if key not in seen:
            seen.add(key)
            deduped.append(root)
    return deduped


def _find_cpython_license() -> pathlib.Path | None:
    for base in (pathlib.Path(sys.base_prefix), pathlib.Path(sys.prefix)):
        cand = base / "LICENSE.txt"
        if _is_symlink_or_junction(cand):
            continue
        if cand.is_file():
            return cand.resolve()
    return None


def _extract_pydantic_core_crates() -> list[tuple[str, str, str]]:
    """Read statically-linked Rust crates from pydantic-core CycloneDX SBOM if present."""
    try:
        dist = importlib.metadata.distribution("pydantic-core")
    except importlib.metadata.PackageNotFoundError:
        return list(_FALLBACK_PYDANTIC_CORE_CRATES)
    for rel in sorted(dist.files or (), key=str):
        rel_posix = str(rel).replace("\\", "/")
        if not rel_posix.lower().endswith(".cyclonedx.json"):
            continue
        located = pathlib.Path(str(dist.locate_file(rel)))
        raw_text = _safe_read_bounded_text(located)
        if not raw_text:
            continue
        try:
            doc: Any = json.loads(raw_text)
        except ValueError:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("components"), list):
            continue
        parsed: list[tuple[str, str, str]] = []
        for comp in doc["components"]:
            if not isinstance(comp, dict) or comp.get("scope") == "excluded":
                continue
            cname = str(comp.get("name", "")).strip()
            cver = str(comp.get("version", "")).strip()
            if not cname:
                continue
            lics = comp.get("licenses")
            exprs: list[str] = []
            if isinstance(lics, list):
                for lic_item in lics:
                    if not isinstance(lic_item, dict):
                        continue
                    expr = lic_item.get("expression")
                    if isinstance(expr, str) and expr.strip():
                        exprs.append(expr.strip())
                    else:
                        nested = lic_item.get("license")
                        if isinstance(nested, dict):
                            lid = nested.get("id") or nested.get("name")
                            if isinstance(lid, str) and lid.strip():
                                exprs.append(lid.strip())
            parsed.append((cname, cver, ", ".join(exprs) or "See upstream"))
        if parsed:
            parsed.sort(key=lambda item: (item[0].lower(), item[1]))
            return parsed
    return list(_FALLBACK_PYDANTIC_CORE_CRATES)


def _format_rust_crates_section(crates: Sequence[tuple[str, str, str]]) -> str:
    lines = [
        "--- Statically-Linked Rust Crates inside _pydantic_core ---",
        "The compiled _pydantic_core extension statically links the following Rust crates",
        "(from pydantic-core CycloneDX SBOM). Full texts for Unicode-3.0, zlib, MIT, and",
        "Apache-2.0 licenses are included in this document.",
        "",
    ]
    for name, version, lic_expr in crates:
        ver_part = f"=={version}" if version else ""
        lines.append(f"- {name}{ver_part} ({lic_expr})")
    return "\n".join(lines)


def _collect_installed_dist_licenses(
    package_names: Sequence[str],
) -> list[tuple[str, str, pathlib.Path, str]]:
    collected: list[tuple[str, str, pathlib.Path, str]] = []
    for pkg_name in package_names:
        try:
            dist = importlib.metadata.distribution(pkg_name)
        except importlib.metadata.PackageNotFoundError:
            continue
        version = str(dist.version or "")
        norm = _normalize_dist_name(pkg_name)
        seen_paths: set[pathlib.Path] = set()
        for rel in sorted(dist.files or (), key=str):
            rel_posix = str(rel).replace("\\", "/")
            base_lower = pathlib.Path(rel_posix).name.lower()
            if not any(tok in base_lower for tok in _LICENSE_FILE_TOKENS):
                continue
            located = pathlib.Path(str(dist.locate_file(rel)))
            if _is_symlink_or_junction(located) or _is_symlink_or_junction(located.parent):
                continue
            if not located.is_file():
                continue
            resolved = located.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            parts = pathlib.PurePosixPath(rel_posix).parts
            sub_parts: list[str] = []
            if "licenses" in parts:
                idx = parts.index("licenses")
                sub_parts = [p for p in parts[idx + 1 : -1] if p not in ("", ".", "..")]
            dest_dir = (
                f"licenses/third_party/{norm}/{'/'.join(sub_parts)}"
                if sub_parts
                else f"licenses/third_party/{norm}"
            )
            collected.append((pkg_name, version, resolved, dest_dir))
    return collected


def _build_runtime_notice_header(crate_count: int) -> list[str]:
    return [
        "DS5SenseLink — Legal Notices & Third-Party Attributions",
        "=" * 64,
        "DS5SenseLink source code is licensed under the MIT License (see bundled LICENSE).",
        "Standalone Windows distributions bundle third-party open-source components and",
        "Microsoft Visual C++ Redistributable runtime DLLs under their respective terms below.",
        "",
        "Runtime & Native Component Notices:",
        "- CPython runtime (python313.dll): Python Software Foundation License v2 (PSF-2.0).",
        "- CPython embedded mimalloc allocator (python313.dll): MIT License, "
        "Copyright (c) 2018-2025 Microsoft Corporation, Daan Leijen.",
        "- CPython embedded HACL* cryptographic primitives (python313.dll / _hashlib): "
        "Apache License, Version 2.0, Copyright (c) INRIA, Microsoft Corporation, "
        "Cryspen, and HACL* Contributors.",
        "- OpenSSL (libcrypto-3-x64.dll, libssl-3-x64.dll): Apache License, Version 2.0 — "
        "Copyright 1998-2026 The OpenSSL Authors. All Rights Reserved.",
        "- libmpdec (_decimal.pyd): BSD-2-Clause License, Copyright (c) 2008-2020 Stefan Krah.",
        "- bzip2 / libbzip2 (_bz2.pyd): bzip2 License, Copyright (C) 1996-2019 Julian R Seward.",
        "- zlib (zlib1.dll / zlib): zlib License, Copyright (C) 1995-2026 Jean-loup Gailly "
        "and Mark Adler.",
        "- XZ Utils / liblzma (_lzma.pyd): BSD Zero Clause License (0BSD) / Public Domain.",
        "- Expat XML parser (pyexpat.pyd, excluded from standalone bundle; MIT License "
        "if present via CPython).",
        "- libffi (libffi-8.dll): MIT License, Copyright (c) 1996-2026 Anthony Green, "
        "Red Hat, Inc. and others.",
        "- aiohttp embedded llhttp parser: MIT License, Copyright (c) 2018 Fedor Indutny.",
        f"- pydantic_core statically-linked Rust crates ({crate_count} crates, see "
        "THIRD_PARTY_LICENSES.txt): includes ICU4X Unicode crates (icu_normalizer, "
        "icu_collections, icu_locid, icu_properties, icu_provider, litemap, tinystr, "
        "writeable, yoke, zerofrom, zerovec) under Unicode-3.0 (Copyright Unicode, Inc. & "
        "The ICU4X Project Developers), foldhash under Zlib, unicode-ident under "
        "(MIT OR Apache-2.0) AND Unicode-DFS-2016, and MIT / Apache-2.0 / BSD-2-Clause / "
        "Unlicense crates (pyo3, pyo3-ffi, serde, serde_json, regex, jiter, speedate, "
        "url, idna, lru, aho-corasick, memchr, uuid, and transitive crates).",
        "- PyInstaller bootloader & runtime hooks (pyi_rth_*): GPL-2.0-or-later WITH "
        "PyInstaller Bootloader Distribution Exception; runtime hooks licensed under "
        "Apache License 2.0.",
        "- Microsoft Visual C++ Redistributable Runtime DLLs (VCRUNTIME140.dll, "
        "VCRUNTIME140_1.dll): Proprietary Microsoft Distributable Code, Copyright (c) "
        "Microsoft Corporation. All rights reserved. Subject to Microsoft Visual Studio "
        "Distributable Code license terms (NOT MIT-licensed). Windows 10/11 OS UCRT "
        "libraries (ucrtbase.dll and api-ms-win-*.dll) are excluded from the bundle.",
        "",
    ]


def _build_native_tpl_sections(rust_crates: Sequence[tuple[str, str, str]]) -> list[str]:
    return [
        "--- Bundled Native Libraries, Embedded Rust Crates & Runtime Terms ---",
        "",
        OPENSSL_LICENSE_TEXT,
        "",
        MIMALLOC_MIT_LICENSE_TEXT,
        "",
        HACL_STAR_LICENSE_TEXT,
        "",
        LIBMPDEC_LICENSE_TEXT,
        "",
        ZLIB_LICENSE_TEXT,
        "",
        LIBLZMA_LICENSE_TEXT,
        "",
        "Expat (pyexpat.pyd, excluded from this standalone bundle): MIT License — "
        "Copyright (c) 1998-2000 Thai Open Source Software Center Ltd and Clark Cooper; "
        "Copyright (c) 2001-2026 Expat maintainers.",
        "",
        LIBFFI_MIT_LICENSE_TEXT,
        "",
        _format_rust_crates_section(rust_crates),
        "",
        UNICODE_3_0_LICENSE_TEXT,
        "",
        MICROSOFT_VCRT_NOTICE_TEXT,
        "",
    ]


def build_consolidated_license_texts(
    *,
    project_license_text: str | None = None,
    collected: Sequence[tuple[str, str, pathlib.Path, str]] | None = None,
    cpython_license: pathlib.Path | None = None,
    include_pyinstaller: bool = True,
) -> tuple[str, str]:
    """Build complete consolidated (NOTICE, THIRD_PARTY_LICENSES.txt) texts."""
    proj_text = (project_license_text or PROJECT_LICENSE_TEXT).strip()
    if collected is None:
        pkgs = (
            (*FALLBACK_LOCKED_PACKAGES, "pyinstaller")
            if include_pyinstaller
            else FALLBACK_LOCKED_PACKAGES
        )
        entries: Sequence[tuple[str, str, pathlib.Path, str]] = _collect_installed_dist_licenses(
            pkgs
        )
    else:
        entries = collected
    py_lic = _find_cpython_license() if cpython_license is None else cpython_license
    rust_crates = _extract_pydantic_core_crates()
    notice_sections = _build_runtime_notice_header(len(rust_crates))
    tpl_sections = [
        "DS5SenseLink — Bundled Third-Party Licenses",
        "=" * 64,
        "",
        "--- DS5SenseLink (MIT License) ---",
        proj_text,
        "",
    ]
    for pkg_name, version, src_path, dest_dir in entries:
        text = src_path.read_text(encoding="utf-8", errors="replace").strip()
        label = f"{pkg_name}=={version}" if version else pkg_name
        tpl_sections.extend([f"--- {label} ({dest_dir}/{src_path.name}) ---", text, ""])
        if "notice" in src_path.name.lower():
            notice_sections.extend([f"--- NOTICE: {label} ---", text, ""])
    if py_lic is not None:
        py_text = py_lic.read_text(encoding="utf-8", errors="replace").strip()
        tpl_sections.extend(["--- CPython Runtime (licenses/cpython/LICENSE.txt) ---", py_text, ""])
    tpl_sections.extend(_build_native_tpl_sections(rust_crates))
    return "\n".join(notice_sections).rstrip() + "\n", "\n".join(tpl_sections).rstrip() + "\n"


def _atomic_write_utf8(dest: pathlib.Path, content: str) -> None:
    if _is_symlink_or_junction(dest) or _is_symlink_or_junction(dest.parent):
        raise ValueError(f"Refusing symlink or junction legal file target: {dest.name}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        tmp_path.write_text(content, encoding="utf-8", newline="\n")
        if _is_symlink_or_junction(dest):
            raise ValueError(f"Refusing symlink or junction legal file target: {dest.name}")
        os.replace(tmp_path, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def write_legal_bundle(
    dest_dir: pathlib.Path,
    *,
    project_license: pathlib.Path | None = None,
    notice_text: str | None = None,
    third_party_text: str | None = None,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """Write companion LICENSE, NOTICE, and THIRD_PARTY_LICENSES.txt files atomically."""
    if _is_symlink_or_junction(dest_dir) or _is_symlink_or_junction(dest_dir.parent):
        raise ValueError(f"Refusing symlink or junction legal output dir: {dest_dir.name}")
    dest_dir.mkdir(parents=True, exist_ok=True)

    lic_text: str | None = None
    if project_license is not None:
        if _is_symlink_or_junction(project_license) or not project_license.is_file():
            raise RuntimeError("Project LICENSE file is missing or unsafe")
        lic_text = project_license.read_text(encoding="utf-8", errors="replace").strip()
    else:
        for root in _default_search_roots():
            found = _safe_read_bounded_text(root / "LICENSE")
            if found:
                lic_text = found
                break
    final_lic = (lic_text or PROJECT_LICENSE_TEXT).strip() + "\n"

    if notice_text is None or third_party_text is None:
        gen_notice, gen_tpl = build_consolidated_license_texts(project_license_text=final_lic)
        final_notice = notice_text if notice_text is not None else gen_notice
        final_tpl = third_party_text if third_party_text is not None else gen_tpl
    else:
        final_notice = notice_text
        final_tpl = third_party_text

    lic_out = dest_dir / "LICENSE"
    notice_out = dest_dir / "NOTICE"
    tpl_out = dest_dir / "THIRD_PARTY_LICENSES.txt"
    _atomic_write_utf8(lic_out, final_lic)
    _atomic_write_utf8(notice_out, final_notice)
    _atomic_write_utf8(tpl_out, final_tpl)
    return lic_out, notice_out, tpl_out


def load_legal_documents(
    *, search_roots: Sequence[pathlib.Path] | None = None
) -> dict[str, str]:
    """Load complete LICENSE, NOTICE, and THIRD_PARTY_LICENSES.txt texts.

    Reads from sys._MEIPASS (frozen PyInstaller bundle), companion directory
    next to the frozen executable, or source repository root, synthesizing
    complete NOTICE / THIRD_PARTY_LICENSES.txt dynamically in source checkouts
    where release notice artifacts have not been built to disk yet.
    """
    roots = list(search_roots) if search_roots is not None else _default_search_roots()
    loaded: dict[str, str] = {}
    for name in LEGAL_DOCUMENT_NAMES:
        for root in roots:
            text = _safe_read_bounded_text(root / name)
            if text:
                loaded[name] = text
                break

    if "LICENSE" not in loaded:
        loaded["LICENSE"] = PROJECT_LICENSE_TEXT.strip()

    if "NOTICE" not in loaded or "THIRD_PARTY_LICENSES.txt" not in loaded:
        gen_notice, gen_tpl = build_consolidated_license_texts(
            project_license_text=loaded["LICENSE"]
        )
        loaded.setdefault("NOTICE", gen_notice.strip())
        loaded.setdefault("THIRD_PARTY_LICENSES.txt", gen_tpl.strip())

    return {name: loaded[name] for name in LEGAL_DOCUMENT_NAMES}


def format_legal_bundle_text(documents: Mapping[str, str] | None = None) -> str:
    """Format LICENSE, NOTICE, and THIRD_PARTY_LICENSES.txt into one readable text bundle."""
    docs = dict(documents) if documents is not None else load_legal_documents()
    banner = "=" * 72
    sections: list[str] = []
    for name in LEGAL_DOCUMENT_NAMES:
        body = str(docs.get(name, "")).strip()
        if not body:
            continue
        sections.append(f"{banner}\n{name}\n{banner}\n\n{body}")
    return "\n\n".join(sections) + ("\n" if sections else "")


__all__ = [
    "FALLBACK_LOCKED_PACKAGES",
    "HACL_STAR_LICENSE_TEXT",
    "LEGAL_DOCUMENT_NAMES",
    "LIBFFI_MIT_LICENSE_TEXT",
    "LIBLZMA_LICENSE_TEXT",
    "LIBMPDEC_LICENSE_TEXT",
    "MICROSOFT_VCRT_NOTICE_TEXT",
    "MIMALLOC_MIT_LICENSE_TEXT",
    "OPENSSL_LICENSE_TEXT",
    "PROJECT_LICENSE_TEXT",
    "UNICODE_3_0_LICENSE_TEXT",
    "ZLIB_LICENSE_TEXT",
    "build_consolidated_license_texts",
    "format_legal_bundle_text",
    "load_legal_documents",
    "write_legal_bundle",
]
