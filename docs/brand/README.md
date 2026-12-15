# Lucifer brand assets

The SVGs are the editable originals. The lowercase lettering is drawn as paths
and needs no installed font. Keep the dot over the i red in both themes.

| Asset | SVG | PNG |
| --- | --- | --- |
| Standalone mark | [Mark](mark.svg) | [512 × 512](mark.png) |
| App icon | [Tile](icon-256.svg) | [256 × 256](icon-256.png) |
| Favicon with a heavier prompt | [Favicon](favicon.svg) | [16 × 16](favicon.png) |
| README on light backgrounds | [Light](logo-horizontal-light.svg) | [Light PNG](logo-horizontal-light.png) |
| README on dark backgrounds | [Dark](logo-horizontal-dark.svg) | [Dark PNG](logo-horizontal-dark.png) |
| GitHub social preview | [Preview](social-preview.svg) | [1280 × 640](social-preview.png) |

The README displays the transparent horizontal PNGs at 600 px wide.
The dark version lets the background show through the prompt.

To refresh the PNGs from this directory with librsvg, run the following commands.

```sh
rsvg-convert -w 512 mark.svg -o mark.png
for name in icon-256 favicon social-preview; do
  rsvg-convert "$name.svg" -o "$name.png"
done
for theme in light dark; do
  rsvg-convert -w 1800 "logo-horizontal-$theme.svg" -o "logo-horizontal-$theme.png"
done
```
