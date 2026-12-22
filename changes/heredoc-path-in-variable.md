### Fixed

- `gate-bash` no longer refuses a script that the same command writes with a here-document to a path in a variable (`S=/tmp/x; cat > $S/a.sh <<'EOF' … EOF`, then `bash $S/a.sh`) as "written earlier in the same command". It reads the here-document, as it does for a literal path.
