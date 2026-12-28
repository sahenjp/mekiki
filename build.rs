fn main() {
    println!("cargo:rerun-if-changed=native/mekiki_kernels.c");
    println!("cargo:rerun-if-changed=native/mekiki_kernels.h");

    #[cfg(feature = "native-c")]
    {
        let mut build = cc::Build::new();
        build.file("native/mekiki_kernels.c").include("native");
        if !build.get_compiler().is_like_msvc() {
            build.flag("-std=c11").flag("-O2");
        }
        build.compile("mekiki_kernels");
    }
}
