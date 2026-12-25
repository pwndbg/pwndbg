{
  pkgs,
  inputs,
  python3 ? pkgs.python3,
  isDev ? false,
  isEditable ? false,
  groups,
  ...
}:
let
  lib = pkgs.lib;
  hacks = pkgs.callPackage inputs.pyproject-nix.build.hacks { };
  workspace = inputs.uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ./..; };

  pyprojectOverlay = workspace.mkPyprojectOverlay {
    sourcePreference = "sdist";
  };

  editableOverlay = workspace.mkEditablePyprojectOverlay {
    root = "$REPO_ROOT";
  };

  pkgsNeedSetuptools = [
    "capstone"
    "capstone6pwndbg"
    "unicorn"
    "parso"
    "paramiko"
    "prompt"
    "colored"
    "pycparser"
    "gnureadline"
    "asttokens"
    "bcrypt"
    "cffi"
    "pexpect"
    "ipython"
    "intervaltree"
    "colored-traceback"
    "psutil"
    "prompt-toolkit"
    "pynacl"
    "pyserial"
    "pwntools"
    "pysocks"
    "requests"
    "six"
    "sortedcontainers"
    "tabulate"
    "tzdata"
    "wcwidth"
    "ropgadget"
    "zstandard"
    "certifi"
    "charset-normalizer"
    "executing"
    "jedi"
    "decorator"
    "mako"
    "markupsafe"
    "matplotlib-inline"
    "pure-eval"
    "pip"
    "pluggy"
    "stack-data"
    "unix-ar"
    "pyelftools"
    "types-requests"
    "types-tabulate"
    "types-pygments"
    "types-docutils"
    "types-psutil"
    "types-gdb"
    "types-setuptools"
    "cryptography"
    "setuptools-scm"
    "trove-classifiers"
    "coverage"
    "mypy-extensions"
    "pytest"
    "mypy"
    "vermin"
    # decomp2dbg deps
    "decomp2dbg"
    "ghidra-bridge"
    "jfx-bridge"
    "tqdm"
    "toml"
    "libbs"
    "networkx"
    "jpype1"
    "pyhidra"
    "ply"
    # end of decomp2dbg deps
    "niche-elf"
  ];
  pkgsNeedFlitcore = [
    "typing-extensions"
    "idna"
    "packaging"
    "mdurl"
    "ptyprocess"
    "pathspec"
    "markdown-it-py"
    "ipython-pygments-lexers"
  ];
  pkgsNeedHatchling = [
    "traitlets"
    "pygments"
    "urllib3"
    "plumbum"
    "rpyc"
    "iniconfig"
    # decomp2dbg deps
    "decomp2dbg"
    # end of decomp2dbg deps
  ];
  pkgsNeedHatchlingFancyReadme = [
    "python-dateutil"
  ];
  pkgsNeedPoetry = [
    "pt"
    "rich"
    "sortedcontainers-stubs"
  ];

  genPkgsNeeded =
    listNeed: pydeps: final: prev:
    (lib.genAttrs listNeed (
      pkgName:
      prev.${pkgName}.overrideAttrs (old: {
        nativeBuildInputs =
          old.nativeBuildInputs ++ final.resolveBuildSystem (lib.genAttrs pydeps (name: [ ]));
      })
    ));

  isBuildWheel = old: lib.strings.hasSuffix ".whl" old.src.name;
  isBuildSource = old: !(isBuildWheel old);
  isCross = pkgs.stdenv.hostPlatform != pkgs.stdenv.buildPlatform;

  pyprojectOverrides1 =
    final: prev:
    (genPkgsNeeded pkgsNeedSetuptools [ "setuptools" ] final prev)
    // (genPkgsNeeded pkgsNeedFlitcore [ "flit-core" ] final prev)
    // (genPkgsNeeded pkgsNeedHatchling [ "hatchling" "hatch-vcs" ] final prev)
    // (genPkgsNeeded pkgsNeedHatchlingFancyReadme [
      "hatchling"
      "hatch-vcs"
      "hatch-fancy-pypi-readme"
    ] final prev)
    // (genPkgsNeeded pkgsNeedPoetry [ "poetry-core" ] final prev);

  dummy = pkgs.runCommand "dummy" { } "mkdir $out";

  withPythonSbom =
    final: package:
    let
      buildPython = pkgs.buildPackages."python${lib.replaceStrings [ "." ] [ "" ] python3.pythonVersion}";
      # build-system-pkgs does not package this Hatch hook.
      sbomPythonPath = buildPython.pkgs.makePythonPath [ buildPython.pkgs.python-sbom ];
    in
    if pkgs.stdenv.hostPlatform.isDarwin && !(buildPython.pkgs ? python-sbom) then
      package.override { sourcePreference = "wheel"; }
    else
      package.overrideAttrs (old: {
        nativeBuildInputs =
          old.nativeBuildInputs
          ++ final.resolveBuildSystem {
            hatchling = [ ];
            hatch-vcs = [ ];
            hatch-fancy-pypi-readme = [ ];
          };
        preBuild = (old.preBuild or "") + ''
          export PYTHONPATH="''${PYTHONPATH:+$PYTHONPATH:}${sbomPythonPath}"
        '';
      });

  pyprojectOverrides2 = final: prev: {
    # paramiko is only used in pwntools for pwnlib.tubes.ssh
    paramiko = dummy;
    pip = dummy;
    uv = dummy;

    # ziglang is only supported on few platforms
    ziglang = prev.ziglang.override {
      sourcePreference = "wheel";
    };

    filelock = withPythonSbom final prev.filelock;
    platformdirs = withPythonSbom final prev.platformdirs;

    psutil = pkgs.callPackage (
      {
        darwin,
        stdenv,
        python3,
        breakpointHook,
      }:
      prev.psutil.overrideAttrs (
        old:
        lib.optionalAttrs isCross {
          buildInputs = [ python3 ];
        }
        // lib.optionalAttrs stdenv.hostPlatform.isAndroid {
          postPatch = (old.postPatch or "") + ''
            substituteInPlace psutil/_common.py \
              --replace-fail 'LINUX = sys.platform.startswith("linux")' 'LINUX = sys.platform.startswith("linux") or sys.platform == "android"'
          '';
        }
        // lib.optionalAttrs stdenv.hostPlatform.isDarwin {
          postPatch = ''
            # stick to the old SDK name for now
            # https://developer.apple.com/documentation/iokit/kiomasterportdefault/
            # https://developer.apple.com/documentation/iokit/kiomainportdefault/
            substituteInPlace psutil/arch/osx/cpu.c \
              --replace-fail kIOMainPortDefault kIOMasterPortDefault
          '';
        }
      )
    ) { };

    capstone = pkgs.callPackage (
      {
        cmake,
        stdenv,
      }:
      prev.capstone.overrideAttrs (
        old:
        lib.optionalAttrs (isBuildSource old) {
          nativeBuildInputs = old.nativeBuildInputs ++ [
            cmake
          ];
        }
      )
    ) { };

    capstone6pwndbg = pkgs.callPackage (
      {
        cmake,
        stdenv,
      }:
      prev.capstone6pwndbg.overrideAttrs (
        old:
        lib.optionalAttrs (isBuildSource old) {
          nativeBuildInputs = old.nativeBuildInputs ++ [
            cmake
          ];
          postPatch =
            (old.postPatch or "")
            + lib.optionalString stdenv.hostPlatform.isAndroid ''
              sed -i '/^add_executable(fuzz_disasm /d; /^target_link_libraries(fuzz_disasm /d' src/CMakeLists.txt
            '';
        }
      )
    ) { };

    unicorn = pkgs.callPackage (
      {
        cmake,
        pkg-config,
        cctools,
        stdenv,
        fetchFromGitHub,
        fetchpatch,
      }:
      prev.unicorn.overrideAttrs (
        old:
        lib.optionalAttrs ((isBuildSource old)) {
          nativeBuildInputs =
            old.nativeBuildInputs
            ++ [
              cmake
              pkg-config
            ]
            ++ lib.optionals stdenv.hostPlatform.isDarwin [
              cctools
            ];

          postPatch =
            lib.optionalString stdenv.hostPlatform.isAndroid ''
              substituteInPlace setup.py \
                --replace-fail '"-DUNICORN_BUILD_TESTS=off"' '"-DUNICORN_BUILD_TESTS=off", "-DANDROID_ABI=arm64-v8a"'
              substituteInPlace unicorn/unicorn_py3/unicorn.py \
                --replace-fail "'linux2': 'libunicorn.so.2'," "'linux2': 'libunicorn.so.2', 'android': 'libunicorn.so.2',"
            ''
            + lib.optionalString stdenv.hostPlatform.isDarwin ''
              substituteInPlace ./src/CMakeLists.txt \
                  --replace-fail 'set(CMAKE_C_COMPILER "/usr/bin/cc")' 'set(CMAKE_C_COMPILER "${stdenv.cc}/bin/${stdenv.cc.targetPrefix}cc")'
            '';
        }
      )
    ) { };

    gnureadline = pkgs.callPackage (
      {
        python3,
        readline,
        ncurses,
      }:
      prev.gnureadline.overrideAttrs (
        old:
        let
          readlineStatic = readline.overrideAttrs (old': {
            configureFlags = (old'.configureFlags or [ ]) ++ [
              "--enable-static"
              "--disable-shared"
            ];
            postInstall = ''
              cp -v ./libhistory.a $out/lib/
              cp -v ./libreadline.a $out/lib/
            '';
          });
        in
        {
          preBuild = ''
            mkdir readline
            cp -rf ${readlineStatic.dev}/include/readline/*.h ./readline/
            cp -rf ${readlineStatic.out}/lib/*.a ./readline/
          '';
          buildInputs = [
            ncurses
          ]
          ++ lib.optionals isCross [
            python3
          ];
        }
      )
    ) { };

    zstandard = pkgs.callPackage (
      { python3 }:
      prev.zstandard.overrideAttrs (old: {
        env =
          (old.env or { })
          // lib.optionalAttrs pkgs.stdenv.hostPlatform.isAndroid {
            NIX_CFLAGS_COMPILE = "-DZDICT_QSORT=ZDICT_QSORT_C90";
          };
        buildInputs =
          (old.buildInputs or [ ])
          ++ lib.optionals isCross [
            python3
          ];
      })
    ) { };

    jfx-bridge = pkgs.callPackage (
      { stdenv }:
      prev.jfx-bridge.overrideAttrs (old: {
        postPatch = ''
          substituteInPlace ./setup.py \
            --replace-fail 'git describe --tags' 'echo ${old.version}'
        '';
      })
    ) { };

    jpype1 = pkgs.callPackage (
      {
        python3,
        cmake,
        stdenv,
      }:
      prev.jpype1.overrideAttrs (
        old:
        {
          buildInputs =
            (old.buildInputs or [ ])
            ++ lib.optionals isCross [
              python3
            ];
        }
        # jpype1 >= 1.8 ships org.jpype.jar in the sdist and builds with a bundled jni.h,
        # so only cmake + scikit-build-core are needed (no JDK/ant).
        // lib.optionalAttrs ((isBuildSource old) && lib.versionAtLeast old.version "1.8") {
          nativeBuildInputs =
            old.nativeBuildInputs
            ++ [
              cmake
            ]
            ++ final.resolveBuildSystem { scikit-build-core = [ ]; };
        }
        # Fixes for cross builds:
        # - scikit-build-core passes the include dir of the build-platform interpreter to CMake
        #   (e.g. "LONG_BIT definition appears wrong" on 32-bit targets),
        # - the post-build linkage check calls an unprefixed `readelf`.
        // lib.optionalAttrs ((isBuildSource old) && isCross) {
          env = (old.env or { }) // {
            CMAKE_ARGS = "-DPython3_INCLUDE_DIR=${python3}/include/${python3.libPrefix}";
          };
          postPatch = (old.postPatch or "") + ''
            substituteInPlace native/CMakeLists.txt \
              --replace-fail 'readelf -d' '${stdenv.cc.targetPrefix}readelf -d'
          '';
        }
      )
    ) { };

    ghidra-bridge = pkgs.callPackage (
      { }:
      prev.ghidra-bridge.overrideAttrs (old: {
        postPatch = ''
          substituteInPlace ./setup.py \
            --replace-fail 'git describe --tags' 'echo ${old.version}'
        '';
      })
    ) { };

    gdb-for-pwndbg = pkgs.callPackage (
      { python3, autoPatchelfHook }:
      prev.gdb-for-pwndbg.overrideAttrs (old: {
        nativeBuildInputs = builtins.filter (x: x != autoPatchelfHook) old.nativeBuildInputs;
        postFixup = ''
          for f in ${python3}/lib/libpython*; do
            name=$(basename "$f")
            ln -s "$f" "$out/lib/$name";
          done
        '';
      })
    ) { };

    lldb-for-pwndbg = pkgs.callPackage (
      { python3, autoPatchelfHook }:
      prev.lldb-for-pwndbg.overrideAttrs (old: {
        nativeBuildInputs = builtins.filter (x: x != autoPatchelfHook) old.nativeBuildInputs;
        postFixup = ''
          for f in ${python3}/lib/libpython*; do
            name=$(basename "$f")
            ln -s "$f" "$out/lib/$name";
          done
        '';
      })
    ) { };
  };

  androidOverrides =
    _: prev:
    let
      androidWheel = old: {
        ANDROID_API_LEVEL = pkgs.stdenv.hostPlatform.androidSdkVersion;
        uvPipInstallFlags = (old.uvPipInstallFlags or [ ]) ++ [
          "--python-platform=${pkgs.stdenv.hostPlatform.parsed.cpu.name}-linux-android"
        ];
      };
    in
    lib.optionalAttrs pkgs.stdenv.hostPlatform.isAndroid {
      gdb-for-pwndbg = prev.gdb-for-pwndbg.overrideAttrs androidWheel;
      lldb-for-pwndbg = prev.lldb-for-pwndbg.overrideAttrs androidWheel;
      decomp2dbg = dummy;
      libbs = dummy;
      ziglang =
        let
          arch = pkgs.stdenv.hostPlatform.parsed.cpu.name;
          zig = lib.findSingle (
            pkg: pkg.name == "ziglang"
          ) (throw "Missing ziglang") (throw "Ambiguous ziglang") (lib.importTOML ../uv.lock).package;
          wheel =
            lib.findSingle (w: builtins.match ".*musllinux_[0-9]+_[0-9]+_${arch}[.]whl" w.url != null)
              (throw "Missing Linux Zig wheel for ${arch}")
              (throw "Ambiguous Zig wheel for ${arch}")
              zig.wheels;
          src = pkgs.fetchurl {
            inherit (wheel) url;
            sha256 = lib.removePrefix "sha256:" wheel.hash;
          };
        in
        pkgs.runCommand "ziglang-${zig.version}"
          {
            nativeBuildInputs = [
              pkgs.pkgsBuildBuild.unzip
              pkgs.pkgsBuildBuild.binutils
            ];
          }
          ''
            dest="$out/${python3.sitePackages}"
            mkdir -p "$dest"
            unzip -q ${src} -d "$dest"
            test -x "$dest/ziglang/zig"
            readelf -l -d "$dest/ziglang/zig" > elf-info
            if grep -Eq 'INTERP|NEEDED' elf-info; then
              echo "Android requires a static Zig executable" >&2
              exit 1
            fi
          '';
    };

  overlays = lib.composeManyExtensions [
    inputs.pyproject-build-systems.overlays.default
    pyprojectOverlay
    pyprojectOverrides1
    pyprojectOverrides2
    androidOverrides
    (final: prev: {
      pythonPkgsBuildHost = prev.pythonPkgsBuildHost.overrideScope (
        lib.composeManyExtensions [
          inputs.pyproject-build-systems.overlays.default
        ]
      );
    })
  ];

  baseSet = pkgs.callPackage inputs.pyproject-nix.build.packages {
    python = python3;
    stdenv = pkgs.stdenv.override {
      targetPlatform = pkgs.stdenv.targetPlatform // {
        # See https://en.wikipedia.org/wiki/MacOS_version_history#Releases for more background on version numbers.
        darwinSdkVersion = "13.0";
      };
    };
  };
  pythonSet = baseSet.overrideScope overlays;
  editablePythonSet = pythonSet.overrideScope (
    lib.composeManyExtensions [
      inputs.pyproject-build-systems.overlays.default
      editableOverlay
      pyprojectOverrides1
      pyprojectOverrides2
      androidOverrides
      (final: prev: {
        pythonPkgsBuildHost = prev.pythonPkgsBuildHost.overrideScope (
          lib.composeManyExtensions [
            inputs.pyproject-build-systems.overlays.default
          ]
        );
      })
      (final: prev: {
        pwndbg = prev.pwndbg.overrideAttrs (old: {
          nativeBuildInputs =
            old.nativeBuildInputs
            ++ final.resolveBuildSystem {
              editables = [ ];
            };
        });
      })
    ]
  );

  pyenv = pythonSet.mkVirtualEnv "pwndbg-env" {
    pwndbg =
      [ ]
      ++ lib.optionals isDev [
        "dev"
        "tests"
        # We don't need linters in "dev" build
        # "lint"
      ]
      ++ groups;
  };

  pyenvEditable = editablePythonSet.mkVirtualEnv "pwndbg-editable-env" {
    pwndbg =
      [ ]
      ++ lib.optionals isDev [
        "dev"
        "tests"
      ]
      ++ groups;
  };

  final = (if isEditable then pyenvEditable else pyenv).overrideAttrs (old: {
    meta = {
      python3 = python3;
    };
  });
in
final
