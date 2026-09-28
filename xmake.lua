set_project("gomemdump")
set_version("0.1.0")

add_rules("mode.debug", "mode.release")

-- Android config
local android_api     = "21"
local android_outname = "gomemdump-android-arm64"
local android_remote  = "/data/local/tmp/gomemdump-bin"

-- resolve ndk clang for android/arm64
local function android_cc()
    local ndk = os.getenv("ANDROID_NDK_HOME")
    if not ndk or ndk == "" then
        raise("ANDROID_NDK_HOME not set")
    end
    local host = os.host() -- linux|macosx
    local host_tag = (host == "macosx") and "darwin-x86_64" or "linux-x86_64"
    local cc = path.join(ndk, "toolchains", "llvm", "prebuilt", host_tag, "bin",
                         "aarch64-linux-android" .. android_api .. "-clang")
    if not os.isfile(cc) then
        raise("android clang not found: " .. cc)
    end
    return cc
end

-- CLI Binary (host)
target("gomemdump")
    set_kind("binary")
    set_targetdir("dist")
    on_build(function (target)
        local ldflags = is_mode("release") and "-s -w" or ""
        os.execv("go", {"build", "-trimpath", "-ldflags=" .. ldflags,
                        "-o", target:targetfile(), "./cmd"})
    end)

-- Shared Library (host)
target("libgomemdump")
    set_kind("shared")
    set_basename("gomemdump")
    set_targetdir("dist")
    on_build(function (target)
        local ldflags = is_mode("release") and "-s -w" or ""
        os.execv("go", {"build", "-buildmode=c-shared", "-trimpath",
                        "-ldflags=" .. ldflags, "-o", target:targetfile(), "./cmd"})
    end)

-- Android arm64 CLI binary
target("android")
    set_kind("phony")
    set_targetdir("dist")
    on_build(function (target)
        local cc = android_cc()
        local outfile = path.join("dist", android_outname)
        local ldflags = is_mode("release") and "-s -w" or ""
        os.mkdir("dist")
        os.execv("go", {"build", "-trimpath", "-ldflags=" .. ldflags,
                        "-o", outfile, "./cmd"},
                 {envs = {
                     GOOS    = "android",
                     GOARCH  = "arm64",
                     CGO_ENABLED = "1",
                     CC      = cc,
                 }})
        cprint("${green}[+]${clear} built %s", outfile)
    end)

-- Android push + run as root
-- usage: xmake android-run -- <pid_or_pkg> [lib_filter] [-v N]
task("android-run")
    set_menu({
        usage = "xmake android-run [-- args...]",
        description = "push android binary and run on device via adb (root)",
        options = {
            {nil, "usb", "k", nil, "select the USB device (adb -d)"},
            {nil, "serial", "kv", nil, "select an ADB device by serial"},
            {nil, "args", "vs", nil, "arguments forwarded to gomemdump"},
        },
    })
    on_run(function ()
        import("core.base.option")
        import("core.project.task")

        -- detect adb
        local adb = try { function () return os.iorunv("which", {"adb"}):trim() end }
        if not adb or adb == "" then
            raise("adb not found in PATH")
        end

        local usb = option.get("usb")
        local serial = option.get("serial")
        if usb and serial then
            raise("use either --usb or --serial")
        end

        task.run("build", {target = "android"})
        local outfile = path.join("dist", android_outname)
        if not os.isfile(outfile) then
            raise("android binary missing: " .. outfile)
        end
        local function run_adb(args)
            local selected = {}
            if usb then
                table.insert(selected, "-d")
            elseif serial then
                table.insert(selected, "-s")
                table.insert(selected, serial)
            end
            for _, arg in ipairs(args) do
                table.insert(selected, arg)
            end
            os.execv(adb, selected)
        end
        local function shell_quote(arg)
            return "'" .. arg:gsub("'", "'\\''") .. "'"
        end

        -- push
        cprint("${blue}[push]${clear} %s -> %s", outfile, android_remote)
        run_adb({"push", outfile, android_remote})
        run_adb({"shell", "chmod", "755", android_remote})

        -- forward cli args
        local args = option.get("args") or {}
        local shell_args = {shell_quote(android_remote)}
        for _, a in ipairs(args) do
            table.insert(shell_args, shell_quote(a))
        end
        local cmdline = table.concat(shell_args, " ")

        cprint("${blue}[run]${clear} su -c '%s'", cmdline)
        run_adb({"shell", "su -c " .. shell_quote(cmdline)})
    end)
