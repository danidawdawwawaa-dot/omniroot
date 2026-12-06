# Keep the daemon client's JSON parsing (org.json is platform, nothing to keep).
# Compose has no reflection needs. Nothing app-specific to preserve yet.
-dontwarn org.jetbrains.annotations.**
