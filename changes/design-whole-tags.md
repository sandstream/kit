### Fixed

- `kit design` now reads a tag that is broken over several lines. Such a tag was never checked, so a file full of them was reported as having no obvious a11y omissions.
- `kit design` no longer reports an attribute as missing when it comes after an arrow function (`onChange={(e) => …} aria-label="…"`), and does not judge a tag that takes its attributes from `{...props}`.
- `kit design` accepts a `<label>` around an input, or one in the same file that names its id.
