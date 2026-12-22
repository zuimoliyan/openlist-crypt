"""Built-in defaults compiled into the executable.

The default profile lives inside the exe itself: on first launch (or when the
local config file is brand new) the program seeds this profile automatically.

Starting with v1.3.0 a profile carries the four crypt parameters as well, so a
profile is the complete scheme (name + password + salt + crypt parameters).
The default values match the UI picture: standard / directory names encrypted
/ base64 / suffix .bin.
"""

DEFAULT_OP = {
    "filename_encryption": "standard",
    "directory_name_encryption": True,
    "encrypted_suffix": ".bin",
    "filename_encoding": "base64",
}

DEFAULT_PROFILE = {
    "id": "default",
    "name": "默认配置",
    "password": "zuimoliyan",
    "salt": "___Obfuscated___xJ5otQ31L4ODUp9DQshOGw",
    "filename_encryption": DEFAULT_OP["filename_encryption"],
    "directory_name_encryption": DEFAULT_OP["directory_name_encryption"],
    "encrypted_suffix": DEFAULT_OP["encrypted_suffix"],
    "filename_encoding": DEFAULT_OP["filename_encoding"],
}
