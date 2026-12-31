set_project("ow_rce_patch")
set_version("1.0.0")
set_languages("c++17")
add_rules("mode.debug", "mode.release")

target("ow_rce_patch")
    set_kind("binary")
    set_warnings("all")
    add_files("src/main.cpp")
    if is_plat("windows") then
        set_runtimes(is_mode("debug") and "MTd" or "MT")
        add_syslinks("kernel32")
    elseif is_plat("mingw") then
        add_syslinks("kernel32")
    end
