{ nixpkgs, system }:
let
  api = "30";
  native = import nixpkgs { inherit system; };
  archive = native.fetchurl {
    url = "https://dl.google.com/android/repository/android-ndk-r26d-linux.zip";
    hash = "sha256-7v6v58zxd958xXFY2lheevEZu3UEpjYErXGeSyoyi1Q=";
  };
  ndk =
    native.runCommand "ndk-r26d-aarch64-android${api}"
      {
        nativeBuildInputs = [ native.unzip ];
      }
      ''
        root=android-ndk-r26d/toolchains/llvm/prebuilt/linux-x86_64
        rt=lib/clang/17/lib/linux
        triple=aarch64-linux-android
        unzip -q ${archive} "$root/sysroot/usr/include/*" \
          "$root/sysroot/usr/lib/$triple/${api}/*" "$root/sysroot/usr/lib/$triple/lib*" \
          "$root/$rt/libclang_rt.builtins-aarch64-android.a" "$root/$rt/aarch64/libunwind.a"
        cd "$root"
        mkdir -p "$out/resource/lib/linux"
        mv sysroot "$out/"
        cp "$rt/libclang_rt.builtins-aarch64-android.a" "$out/resource/lib/linux/"
        cp "$rt/aarch64/libunwind.a" "$out/sysroot/usr/lib/$triple/"
        ln -s sysroot/usr/include "$out/include"
        ln -s sysroot/usr/lib/$triple/${api} "$out/lib"
      '';
in
import nixpkgs {
  inherit system;
  crossSystem = nixpkgs.lib.systems.examples.aarch64-android // {
    androidSdkVersion = api;
  };
  config.replaceCrossStdenv =
    { buildPackages, baseStdenv }:
    let
      llvm = buildPackages.llvmPackages;
      cc = buildPackages.wrapCCWith {
        cc = llvm.clang-unwrapped;
        bintools = llvm.bintools;
        libc = ndk;
        extraBuildCommands = ''
          mkdir -p "$out/resource"
          ln -s ${llvm.clang-unwrapped.lib}/lib/clang/${nixpkgs.lib.versions.major llvm.clang-unwrapped.version}/include "$out/resource/include"
          ln -s ${ndk}/resource/lib "$out/resource/lib"
          echo "-resource-dir=$out/resource" >> "$out/nix-support/cc-cflags"
          substituteInPlace "$out/nix-support/cc-cflags" --replace-fail "-D__ANDROID_API__=${api}" ""
        '';
        nixSupport.cc-cflags = [
          "--target=aarch64-linux-android${api}"
          "--ld-path=${llvm.bintools}/bin/${baseStdenv.hostPlatform.config}-ld.lld"
          "--sysroot=${ndk}/sysroot"
          "-Wno-unused-command-line-argument"
        ];
      };
    in
    baseStdenv.override { inherit cc; };
  crossOverlays = [
    (final: prev: {
      bionic = ndk;
      python314 = prev.python314.override { libuuid = null; };
      openssl = prev.openssl.override { enableKTLS = false; };
      tzdata = prev.tzdata.overrideAttrs (old: {
        makeFlags = old.makeFlags ++ [ "CFLAGS+=-DHAVE_ISSETUGID=0" ];
      });
    })
  ];
}
