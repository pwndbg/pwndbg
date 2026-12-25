{
  pkgs,
  pwndbg,
  ...
}:
let
  pkgsNative = pkgs.pkgsBuildHost;
  lib = pkgs.lib;

  isLLDB = pwndbg.meta.isLLDB;
  isAndroid = pkgs.stdenv.hostPlatform.isAndroid;
  python3 = pwndbg.meta.pwndbgVenv.meta.python3;
  pwndbgVenv = pwndbg.meta.pwndbgVenv;
  androidDebugger =
    if isLLDB then
      {
        client = "lldb_for_pwndbg/_vendor/bin/lldb";
        server = "lldb/bin/lldb-server";
      }
    else
      {
        client = "gdb_for_pwndbg/_vendor/bin/gdb";
        server = "gdb_for_pwndbg/_vendor/bin/gdbserver";
      };

  bundler = pkgsNative.callPackage ./bundle {
    androidNdk = if isAndroid then pkgs.bionic else null;
  };

  ldName = lib.readFile (
    pkgsNative.runCommand "pwndbg-bundle-ld-name-IFD" { nativeBuildInputs = [ pkgsNative.patchelf ]; }
      ''
        echo -n $(basename $(patchelf --print-interpreter "${python3}/bin/python3")) > $out
      ''
  );
  ldLoader = lib.optionalString (
    pkgs.stdenv.hostPlatform.isLinux && !isAndroid
  ) "\"$dir/lib/${ldName}\"";
  shell = if isAndroid then "/system/bin/sh" else "/bin/sh";

  # ncurses for the bundled Python (readline, _curses, gnureadline). gdb/lldb come from wheels
  # with their own static ncurses. Bundled first, so it replaces the libraries nixpkgs' python
  # links against (same version and soname).
  # - terminfo dirs of the host compiled in (nixpkgs' default is its own store path, which
  #   nuke-refs breaks): https://github.com/pwndbg/pwndbg/issues/2531
  # - common terminals compiled in (`--with-fallbacks`), for systems without a terminfo database
  #   (minimal containers, ...). The database on disk, $TERMINFO, ~/.terminfo and $TERMINFO_DIRS
  #   are still searched first.
  ncursesPortable = pkgs.ncurses.overrideAttrs (old: {
    configureFlags =
      old.configureFlags
      ++ [
        "--with-terminfo-dirs=${
          lib.concatStringsSep ":" (
            if pkgs.stdenv.hostPlatform.isDarwin then
              [ "/usr/share/terminfo" ]
            else
              [
                "/etc/terminfo" # Debian, Fedora, Gentoo
                "/lib/terminfo" # Debian
                "/usr/share/terminfo" # upstream default, probably all FHS-based distros
                "/run/current-system/sw/share/terminfo" # NixOS
              ]
          )
        }"
        "--with-fallbacks=${
          lib.concatStringsSep "," [
            "xterm"
            "xterm-256color"
            "xterm-color"
            "xterm-direct"
            "screen"
            "screen-256color"
            "tmux"
            "tmux-256color"
            "linux"
            "vt100"
            "vt102"
            "vt220"
            "ansi"
            "dumb"
            "rxvt"
            "rxvt-256color"
            "alacritty"
            "foot"
            "wezterm"
            "kitty"
            "ghostty"
            "contour"
            "st-256color"
            "putty"
            "putty-256color"
            "konsole"
            "konsole-256color"
            "gnome"
            "gnome-256color"
            "vte"
            "vte-256color"
            "iterm"
            "iterm2"
            "nsterm" # also nsterm-256color, an alias
            "mintty"
            "cygwin"
          ]
        }"
        # the fallback entries are generated with the build machine's tic/infocmp
        "--with-tic-path=${pkgs.buildPackages.ncurses}/bin/tic"
        "--with-infocmp-path=${pkgs.buildPackages.ncurses}/bin/infocmp"
        # only the libraries are bundled (no tic/tput/..., no terminfo files in $out)
        "--without-progs"
        "--without-tests"
        "--disable-db-install"
      ]
      # macOS' database uses hex-named subdirectories (`78/xterm`). configure picks the layout from
      # the case sensitivity of the build dir, so a case-sensitive /nix volume gets `x/xterm`.
      ++ lib.optional pkgs.stdenv.hostPlatform.isDarwin "--disable-mixed-case";
    postInstall = old.postInstall + ''
      rm -f $out/lib/terminfo
    '';
  });

  # OpenSSL for the bundled Python (ssl, urllib; `requests` uses certifi instead), bundled first
  # like ncursesPortable. nixpkgs' default CA file is the Nix profile's bundle (macOS) or
  # /etc/ssl/certs/ca-certificates.crt (Linux, missing on RHEL-likes), and the default dir is
  # in the store. The patch lets the default file be a `:`-separated list, the first one that
  # loads is used; the hashed dirs are searched in addition. NIX_SSL_CERT_FILE, SSL_CERT_FILE
  # and SSL_CERT_DIR still take precedence.
  opensslPortable =
    let
      files =
        if pkgs.stdenv.hostPlatform.isDarwin then
          [ "/etc/ssl/cert.pem" ] # system bundle
        else
          [
            "/etc/ssl/certs/ca-certificates.crt" # Debian, Ubuntu, Arch, Alpine, Gentoo, NixOS
            "/etc/pki/tls/certs/ca-bundle.crt" # RHEL, CentOS, Fedora, Amazon Linux
            "/etc/ssl/ca-bundle.pem" # openSUSE
            "/etc/ssl/cert.pem" # Alpine, Void
          ];
      dirs = [
        "/etc/ssl/certs" # Debian, Ubuntu, Arch, openSUSE
      ]
      ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [
        "/etc/pki/ca-trust/extracted/pem/directory-hash" # RHEL 9
      ];
      file = lib.concatStringsSep ":" files;
      dir = lib.concatStringsSep ":" dirs;
    in
    pkgs.openssl.overrideAttrs (old: {
      patches =
        (builtins.filter (patch: !isAndroid || baseNameOf patch != "use-etc-ssl-certs.patch") old.patches)
        ++ [ ./patches/openssl-default-cert-file-list.patch ]
        ++ lib.optional isAndroid ./patches/openssl-android-cacerts.patch
        ++ lib.optional pkgs.stdenv.hostPlatform.isDarwin ./patches/openssl-darwin-sectrust.patch;
      env =
        (old.env or { })
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          NIX_LDFLAGS = (old.env.NIX_LDFLAGS or "") + " -framework Security -framework CoreFoundation";
        };
      postPatch = (old.postPatch or "") + ''
        sed -i include/internal/common.h \
          -e 's|^#define X509_CERT_FILE \(OPENSSLDIR \)\?"/[^"]*"$|#define X509_CERT_FILE "${file}"|' \
          -e 's|^#define X509_CERT_DIR OPENSSLDIR "/certs"$|#define X509_CERT_DIR "${dir}"|'
        grep -q '^#define X509_CERT_FILE "${file}"$' include/internal/common.h
        grep -q '^#define X509_CERT_DIR "${dir}"$' include/internal/common.h
      '';
      # Only libssl/libcrypto are bundled, as before (the engines/providers were never bundled:
      # their dir is in the store)
      postInstall = (old.postInstall or "") + ''
        rm -rf $out/lib/engines-3 $out/lib/ossl-modules
      '';
      doCheck = false;
    });

  riskEnvsCheck = ''
    quiet=0
    case " $* " in
      *" --quiet "*|*" -q "*) quiet=1 ;;
    esac

    if [ "$quiet" -eq 0 ]; then
      detected=0
      platform=$(uname -s)

      if [ "$platform" = "Darwin" ]; then
        if [ -n "$DYLD_LIBRARY_PATH" ] || \
           [ -n "$DYLD_INSERT_LIBRARIES" ] || \
           [ -n "$DYLD_FALLBACK_LIBRARY_PATH" ] || \
           [ -n "$DYLD_FRAMEWORK_PATH" ]; then
          detected=1
        fi
      else
        if [ -n "$LD_LIBRARY_PATH" ] || [ -n "$LD_PRELOAD" ]; then
          detected=1
        fi
      fi

      if [ "$detected" -eq 1 ]; then
        echo
        echo "WARNING: Potentially problematic environment variables detected!"
        echo "These may cause library loading issues with debugging tools like pwndbg."
        echo

        if [ "$platform" = "Darwin" ]; then
          [ -n "$DYLD_LIBRARY_PATH" ] && echo "DYLD_LIBRARY_PATH is set to: $DYLD_LIBRARY_PATH"
          [ -n "$DYLD_INSERT_LIBRARIES" ] && echo "DYLD_INSERT_LIBRARIES is set to: $DYLD_INSERT_LIBRARIES"
        else
          [ -n "$LD_LIBRARY_PATH" ] && echo "LD_LIBRARY_PATH is set to: $LD_LIBRARY_PATH"
          [ -n "$LD_PRELOAD" ] && echo "LD_PRELOAD is set to: $LD_PRELOAD"
        fi

        echo
      fi >&2
    fi
  '';
  commonEnvs =
    lib.optionalString isAndroid ''
      if [ -z "$XDG_CACHE_HOME" ] && [ ! -w "$HOME" ]; then
        export XDG_CACHE_HOME="$dir/.cache"
      fi
    ''
    + lib.optionalString (isAndroid && isLLDB) ''
      if [ ! -w "$HOME" ]; then
        export HOME="$dir"
      fi
      export LLDB_DEBUGSERVER_PATH="$dir/${python3.sitePackages}/${androidDebugger.server}"
    ''
    + lib.optionalString (pkgs.stdenv.hostPlatform.isLinux && !isAndroid && isLLDB) ''
      export LLDB_DEBUGSERVER_PATH="$dir/bin/lldb-server"
    ''
    + ''
      export PYTHONNOUSERSITE=1
      export __PYVENV_LAUNCHER__="$dir/bin/python3"
      export PATH="$dir/bin/:$PATH"
    '';

  macosQuarantine = lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
    libpython="libpython${python3.pythonVersion}.dylib"

    if command -v xattr >/dev/null 2>&1 && command -v grep >/dev/null 2>&1; then
      if xattr -x "$dir/lib/$libpython" 2>/dev/null | grep -q com.apple.quarantine; then
        echo "Error: The pwndbg is marked as quarantined by macOS."
        echo "To fix this, run the following command:"
        echo ""
        echo "  xattr -rd com.apple.quarantine \"$dir\""
        echo ""
        exit 1
      fi
    fi
  '';

  wrapperBinPy =
    file:
    pkgs.writeScript "pwndbg-wrapper-bin-py" ''
      #!${shell}
      dir="$(cd -- "$(dirname "$(dirname "$(realpath "$0")")")" >/dev/null 2>&1 ; pwd -P)"
      exec "$dir/bin/python3" "$dir/${file}" "$@"
    '';
  wrapperBin =
    file:
    pkgs.writeScript "pwndbg-wrapper-bin" ''
      #!${shell}
      dir="$(cd -- "$(dirname "$(dirname "$(realpath "$0")")")" >/dev/null 2>&1 ; pwd -P)"
      ${commonEnvs}
      ${riskEnvsCheck}
      ${macosQuarantine}
      exec ${ldLoader} "$dir/${file}" "$@"
    '';

  pwndbgGdbBundled = bundler (
    [
      "${lib.getLib ncursesPortable}/lib/"
      "lib/"

      "${lib.getLib opensslPortable}/lib/"
      "lib/"
    ]
    ++ (lib.optionals ((pkgs.libffi_portable or null) != null) [
      "${lib.getLib pkgs.libffi_portable}/lib/"
      "lib/"
    ])
    ++ [
      "${python3}/bin/python3"
      "exe/python3"

      "${pwndbgVenv}/lib/"
      "lib/"

      "${python3}/lib/"
      "lib/"

      "${pwndbgVenv}/bin/pwndbg"
      "exe/pwndbg"

      "${pwndbgVenv}/bin/gdb"
      "exe/gdb"

      "${pwndbgVenv}/bin/gdbserver"
      "exe/gdbserver"

      "${wrapperBinPy "exe/pwndbg"}"
      "bin/pwndbg"

      "${wrapperBinPy "exe/gdb"}"
      "bin/gdb"

      "${wrapperBinPy "exe/gdbserver"}"
      "bin/gdbserver"

      "${wrapperBin "exe/python3"}"
      "bin/python3"
    ]
  );

  pwndbgLldbBundled = bundler (
    [
      "${lib.getLib ncursesPortable}/lib/"
      "lib/"

      "${lib.getLib opensslPortable}/lib/"
      "lib/"
    ]
    ++ (lib.optionals ((pkgs.libffi_portable or null) != null) [
      "${lib.getLib pkgs.libffi_portable}/lib/"
      "lib/"
    ])
    ++ [
      "${pwndbgVenv}/lib/"
      "lib/"

      "${python3}/lib/"
      "lib/"

      "${python3}/bin/python3"
      "exe/python3"

      "${pwndbgVenv}/bin/pwndbg-lldb"
      "exe/pwndbg-lldb"

      "${pwndbgVenv}/bin/lldb"
      "exe/lldb"

      "${pwndbgVenv}/bin/lldb-server"
      "exe/lldb-server"

      "${wrapperBinPy "exe/pwndbg-lldb"}"
      "bin/pwndbg-lldb"

      "${wrapperBinPy "exe/lldb"}"
      "bin/lldb"

      "${wrapperBinPy "exe/lldb-server"}"
      "bin/lldb-server"

      "${wrapperBin "exe/python3"}"
      "bin/python3"
    ]
  );
  pwndbgBundled = if isLLDB then pwndbgLldbBundled else pwndbgGdbBundled;

  portable =
    pkgsNative.runCommand "portable-${pwndbg.name}"
      {
        meta = {
          name = pwndbg.name;
          version = pwndbg.version;
          architecture =
            if isAndroid then pkgs.stdenv.hostPlatform.config else pwndbgVenv.stdenv.targetPlatform.system;
        };
      }
      ''
        mkdir -p $out/pwndbg/
        # copy
        cp -rf ${pwndbgBundled}/* $out/pwndbg/

        # writable out
        chmod -R +w $out

        # remove unneeded dirs
        rm -rf $out/pwndbg/lib/pkgconfig
        find $out/pwndbg/lib/${python3.libPrefix}/ -type d -name "__pycache__" -exec rm -rf {} +
        find $out/pwndbg/lib/${python3.libPrefix}/ -maxdepth 1 -type d -name "config-*" -exec rm -rf {} +

        # EXTERNALLY-MANAGED info
        echo -e "[externally-managed]\nError=This is a pwndbg-portable installation.\n Installing additional dependencies is not supported." > $out/pwndbg/lib/${python3.libPrefix}/EXTERNALLY-MANAGED

        sed -i 's@/nix/store/.*/bin/sh@${shell}@' $out/pwndbg/lib/${python3.libPrefix}/subprocess.py

        # remove /nix/store references in all files
        find $out/pwndbg/ -type f -exec ${pkgsNative.nukeReferences}/bin/nuke-refs {} +

        ${lib.optionalString isAndroid ''
          for lib in libc.so libdl.so liblog.so libm.so; do
            if [ -e "$out/pwndbg/lib/$lib" ]; then
              echo "Bundled Android system library $lib" >&2
              exit 1
            fi
          done
          site="$out/pwndbg/${python3.sitePackages}"
          for exe in "$out/pwndbg/exe/python3" "$site/${androidDebugger.client}" "$site/${androidDebugger.server}"; do
            if [ "$(${pkgsNative.patchelf}/bin/patchelf --print-interpreter "$exe")" != /system/bin/linker64 ]; then
              echo "Unexpected Android interpreter for $exe" >&2
              exit 1
            fi
          done
        ''}

        # build pycache
        SOURCE_DATE_EPOCH=0 ${pkgsNative.python3}/bin/python3 -c "import compileall; compileall.compile_dir('$out', stripdir='$out', force=True);"
      '';
in
portable
