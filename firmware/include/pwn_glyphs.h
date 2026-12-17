#pragma once
#include <TFT_eSPI.h>

static const char *PWN_G_CERCLE[8] = {
  "#..#..##",
  "##.##..#",
  "....#...",
  "#..##.##",
  "#...#.##",
  "##.##..#",
  "##.#..##",
  "##.#...#",
};
static const char *PWN_G_PIGEON[8] = {
  "#..#..##",
  "##.##.##",
  "......#.",
  "#..#..#.",
  "#..#..#.",
  "##.##.##",
  "##.##.##",
  "##.##.##",
};
static const char *PWN_G_STUDIO[8] = {
  ".#.##.#.",
  "##....##",
  "...#....",
  "##....#.",
  ".#.##.#.",
  "##....##",
  "##.#..##",
  "#..##.##",
};
static const char *PWN_G_DOUBLE[8] = {
  "##.##..#",
  ".#..#.##",
  "........",
  "#..#..##",
  "#..#...#",
  "##.##.##",
  "#..#..##",
  "##.##.#.",
};

static inline void drawGlyphTFT(TFT_eSPI &t, const char *const rws[8], int x, int y, int s, uint16_t c) {
  for (int rr = 0; rr < 8; rr++) for (int cc = 0; cc < 8; cc++)
    if (rws[rr][cc] == '#') t.fillRect(x + cc * s, y + rr * s, s, s, c);
}

// Signature studio : {cercle}{pigeon}{studio} ? largeur totale = 26*s px
static inline void drawStudioSig(TFT_eSPI &t, int x, int y, int s) {
  drawGlyphTFT(t, PWN_G_CERCLE, x, y, s, TFT_DARKGREY);
  drawGlyphTFT(t, PWN_G_PIGEON, x + 9 * s, y, s, 0xFDA8);
  drawGlyphTFT(t, PWN_G_STUDIO, x + 18 * s, y, s, 0xFDA8);
}
