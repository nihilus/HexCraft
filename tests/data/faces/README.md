# Frontal-face fixtures

`obama_portrait.jpg` (384x480) is a downsized copy of the official portrait of
U.S. President Barack Obama, taken in the Oval Office on 6 December 2012.

- Source file: <https://commons.wikimedia.org/wiki/File:President_Barack_Obama.jpg>
  (downloaded from `https://upload.wikimedia.org/wikipedia/commons/8/8d/President_Barack_Obama.jpg`;
  the original as listed by Commons is 2687x3356)
- Author: Official White House Photo by Pete Souza (P120612PS-0463)
- License: public domain. The Commons `imageinfo`/`extmetadata` record for the
  file gives `LicenseShortName: Public domain`, `License: pd` and
  `UsageTerms: Public domain`, as expected for a work of the U.S. federal
  government.
- Derivative: resized to 384x480 and re-encoded as JPEG (quality 88) with
  Pillow's Lanczos resampling; no other alteration.
- Face centre: (192, 103), dark-brown skin.

`kamala_harris_portrait.jpg` (384x480) is a downsized copy of the official
portrait of U.S. Vice President Kamala Harris.

- Source file: <https://commons.wikimedia.org/wiki/File:Kamala_Harris_Vice_Presidential_Portrait.jpg>
  (downloaded rendering, 960x1200:
  `https://thumb.wikimedia.org/wikipedia/commons/thumb/4/41/Kamala_Harris_Vice_Presidential_Portrait.jpg/960px-Kamala_Harris_Vice_Presidential_Portrait.jpg`;
  the original as listed by Commons is 2400x3000)
- Author: Lawrence Jackson, Official White House Photo
  (credit: whitehouse.gov, Vice President Harris portrait, 2021)
- License: public domain. The Commons `imageinfo`/`extmetadata` record for the
  file gives `LicenseShortName: Public domain`, `License: pd` and
  `UsageTerms: Public domain`, as expected for a work of the U.S. federal
  government.
- Derivative: resized to 384x480 and re-encoded as JPEG (quality 88) with
  Pillow's Lanczos resampling; no other alteration.
- Face centre: (190, 160), medium-brown skin.

`joe_biden_portrait.jpg` (384x480) is a downsized copy of the official
portrait of U.S. President Joe Biden, 2021.

- Source file: <https://commons.wikimedia.org/wiki/File:Joe_Biden_presidential_portrait.jpg>
  (downloaded rendering, 960x1200:
  `https://thumb.wikimedia.org/wikipedia/commons/thumb/6/68/Joe_Biden_presidential_portrait.jpg/960px-Joe_Biden_presidential_portrait.jpg`;
  the original as listed by Commons is 2400x3000)
- Author: Adam Schultz, Official White House Photo
  (credit: whitehouse.gov, President Biden portrait, 3 March 2021)
- License: public domain. The Commons `imageinfo`/`extmetadata` record for the
  file gives `LicenseShortName: Public domain`, `License: pd` and
  `UsageTerms: Public domain`, as expected for a work of the U.S. federal
  government.
- Derivative: resized to 384x480 and re-encoded as JPEG (quality 88) with
  Pillow's Lanczos resampling; no other alteration.
- Face centre: (187, 152), light skin. Known cascade miss: the detector
  returns no box covering this centre (see the labelled known-limitation
  test in `tests/media.rs`).

`daniel_inouye_portrait.jpg` (384x511) is a downsized copy of the official
Senate portrait of U.S. Senator Daniel Inouye of Hawaii. The Commons file
itself is the cropped 2008 Senate portrait.

- Source file: <https://commons.wikimedia.org/wiki/File:Daniel_Inouye,_official_Senate_photo_portrait,_2008_(cropped).jpg>
  (downloaded from `https://upload.wikimedia.org/wikipedia/commons/3/3f/Daniel_Inouye%2C_official_Senate_photo_portrait%2C_2008_%28cropped%29.jpg`,
  555x738)
- Author: United States Senate (credit: inouye.senate.gov; Commons
  `DateTimeOriginal: 2008-10-31`)
- License: public domain. The Commons `imageinfo`/`extmetadata` record for the
  file gives `LicenseShortName: Public domain`, `License: pd` and
  `UsageTerms: Public domain`, as expected for a work of the U.S. federal
  government.
- Derivative: resized to 384x511 and re-encoded as JPEG (quality 88) with
  Pillow's Lanczos resampling; no other alteration.
- Face centre: (200, 208), light skin.

`donald_trump_portrait.jpg` (384x480) is a downsized copy of the official
2025 presidential portrait of U.S. President Donald Trump.

- Source file: <https://commons.wikimedia.org/wiki/File:Official_Presidential_Portrait_of_President_Donald_J._Trump_(2025).jpg>
  (downloaded rendering, 960x1200:
  `https://thumb.wikimedia.org/wikipedia/commons/thumb/1/16/Official_Presidential_Portrait_of_President_Donald_J._Trump_%282025%29.jpg/960px-Official_Presidential_Portrait_of_President_Donald_J._Trump_%282025%29.jpg`;
  the original as listed by Commons is 1638x2048)
- Author: Daniel Torok, Official White House Photo (Commons
  `Artist: Daniel Torok`, `Credit: White House Facebook`;
  `DateTimeOriginal: 2025-06-02`)
- License: public domain. The Commons `imageinfo`/`extmetadata` record for the
  file gives `LicenseShortName: Public domain`, `License: pd` and
  `UsageTerms: Public domain`, as expected for a work of the U.S. federal
  government.
- Derivative: resized to 384x480 and re-encoded as JPEG (quality 88) with
  Pillow's Lanczos resampling; no crop or other alteration.
- Face centre: (200, 228), light skin.

The faces fill the upper centre of their frames; the tests in
`tests/media.rs` assert that `detect_faces_in_image` returns a box covering
each recorded face centre (except the labelled Biden known-limitation
test). Together the five fixtures span dark-brown (Obama), medium-brown
(Harris) and light (Biden, Inouye, Trump) skin.

The detector's Haar cascade itself is converted from OpenCV's
`haarcascade_frontalface_default.xml`; the Intel notice that file requires is
retained in the face-detection section of `src/media.rs`.
