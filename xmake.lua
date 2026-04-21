set_project("gomemdump")
set_version("0.0.1")

add_rules("mode.debug", "mode.release")


-- CLI Binary
target("gomemdump")
    set_kind("binary")
    set_targetdir("dist")
    on_build(function (target)
        local ldflags = is_mode("release") and "-s -w" or ""
        os.execv("go", {"build", "-trimpath", "-ldflags=" .. ldflags, "-o", target:targetfile(), "cmd/main.go"})
    end)

-- Shared Library
target("libgomemdump")
    set_kind("shared")
    set_basename("gomemdump")
    set_targetdir("dist")
    on_build(function (target)
        local ldflags = is_mode("release") and "-s -w" or ""
        os.execv("go", {"build", "-buildmode=c-shared", "-trimpath", "-ldflags=" .. ldflags, "-o", target:targetfile(), "cmd/main.go"})
    end)

