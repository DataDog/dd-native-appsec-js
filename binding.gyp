
{
  "targets": [{
    "target_name": "appsec",
    "include_dirs": [
      ".",
      "<!@(node -p \"require('./scripts/lib.js').includePath\")",
      "<!@(node -p \"require('node-addon-api').include\")"
    ],
    "libraries": [
      "<!@(node -p \"require('./scripts/lib.js').libPath\")"
    ],
    "sources": [
      "src/context.cpp",
      "src/convert.cpp",
      "src/evaluation.cpp",
      "src/main.cpp",
      "src/obfuscator.cpp",
      "src/waf_configuration.cpp",
      "src/waf_initialization.cpp"
    ],
    "defines": [ "NAPI_DISABLE_CPP_EXCEPTIONS", "NODE_API_SWALLOW_UNTHROWABLE_EXCEPTIONS" ],
    "xcode_settings": {
      "MACOSX_DEPLOYMENT_TARGET": "14.2.1",
    },
    "conditions": [
      ["OS == 'linux'", {
        "libraries": ["-lm", "-ldl"],
        # Static libddwaf, with its symbols hidden: a shared libddwaf.so would be replaced by
        # any other copy already loaded in the process, since all copies have the same soname.
        "ldflags": ["-Wl,--exclude-libs,ALL", "-Wl,--strip-debug"]
      }],
      ["OS == 'win'", {
        "libraries": ["Ws2_32.lib"],
        "cflags": [
          "/WX"
        ]
      }]
    ]
  }]
}
