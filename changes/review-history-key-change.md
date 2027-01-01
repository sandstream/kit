### Fixed

- A failed review after `kit identity rotate` or `kit panic` no longer locks the review history. Records signed by this computer's earlier or current key are accepted there; a key it never had is still refused.
