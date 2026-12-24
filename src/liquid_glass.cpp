#include "liquid_glass.hpp"
#include "common.hpp"
#include <objidl.h>
#include <gdiplus.h>
#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif
#include <algorithm>
#include <cmath>
#include <cstring>
#include <functional>
#include <mutex>
#include <vector>

namespace bzap::ui {
namespace {

constexpr float Pi = 3.14159265358979323846f;

std::mutex gdiplusMutex;
int gdiplusRefCount = 0;
ULONG_PTR gdiplusToken = 0;

// 动态调用 dwmapi.dll 以兼容 Windows 10 旧版本。
using DwmSetWindowAttributeFn = HRESULT(WINAPI *)(HWND, DWORD, LPCVOID, DWORD);

constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
constexpr DWORD kDwmwaWindowCornerPreference = 33;
constexpr DWORD kDwmwaBorderColor = 34;
constexpr DWORD kDwmwaCaptionColor = 35;
constexpr DWORD kDwmwaTextColor = 36;
constexpr DWORD kDwmwcpRound = 2;

inline float Clamp01(float v) {
    return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v);
}

inline uint8_t ClampByte(float v) {
    if (v <= 0.0f)
        return 0;
    if (v >= 255.0f)
        return 255;
    return (uint8_t)(v + 0.5f);
}

inline uint32_t PackRgb(uint8_t r, uint8_t g, uint8_t b) {
    return 0xFF000000u | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

inline float Lerp(float a, float b, float t) {
    return a + (b - a) * t;
}

inline Gdiplus::Color ToGp(ColorArgb c, float alphaScale = 1.0f) {
    return Gdiplus::Color(ClampByte((float)c.a * Clamp01(alphaScale)), c.r, c.g, c.b);
}

inline void BlendPixel(uint32_t &dst, float sr, float sg, float sb, float sa) {
    if (sa <= 0.001f)
        return;
    if (sa >= 0.999f) {
        dst = PackRgb(ClampByte(sr), ClampByte(sg), ClampByte(sb));
        return;
    }
    float dr = (float)((dst >> 16) & 0xFFu);
    float dg = (float)((dst >> 8) & 0xFFu);
    float db = (float)(dst & 0xFFu);
    float inv = 1.0f - sa;
    dst = PackRgb(ClampByte(sr * sa + dr * inv), ClampByte(sg * sa + dg * inv),
                  ClampByte(sb * sa + db * inv));
}

inline void SampleBilinear(const uint32_t *pixels, int w, int h, float x, float y, float &r, float &g,
                           float &b) {
    if (x < 0.0f)
        x = 0.0f;
    else if (x > (float)(w - 1))
        x = (float)(w - 1);
    if (y < 0.0f)
        y = 0.0f;
    else if (y > (float)(h - 1))
        y = (float)(h - 1);
    int x0 = (int)x;
    int y0 = (int)y;
    int x1 = x0 + 1 < w ? x0 + 1 : x0;
    int y1 = y0 + 1 < h ? y0 + 1 : y0;
    float fx = x - (float)x0;
    float fy = y - (float)y0;
    uint32_t p00 = pixels[(size_t)y0 * w + x0];
    uint32_t p10 = pixels[(size_t)y0 * w + x1];
    uint32_t p01 = pixels[(size_t)y1 * w + x0];
    uint32_t p11 = pixels[(size_t)y1 * w + x1];
    float w00 = (1.0f - fx) * (1.0f - fy);
    float w10 = fx * (1.0f - fy);
    float w01 = (1.0f - fx) * fy;
    float w11 = fx * fy;
    r = ((p00 >> 16) & 0xFFu) * w00 + ((p10 >> 16) & 0xFFu) * w10 + ((p01 >> 16) & 0xFFu) * w01 +
        ((p11 >> 16) & 0xFFu) * w11;
    g = ((p00 >> 8) & 0xFFu) * w00 + ((p10 >> 8) & 0xFFu) * w10 + ((p01 >> 8) & 0xFFu) * w01 +
        ((p11 >> 8) & 0xFFu) * w11;
    b = (p00 & 0xFFu) * w00 + (p10 & 0xFFu) * w10 + (p01 & 0xFFu) * w01 + (p11 & 0xFFu) * w11;
}

inline float SampleChannelBilinear(const uint32_t *pixels, int w, int h, float x, float y, int shift) {
    if (x < 0.0f)
        x = 0.0f;
    else if (x > (float)(w - 1))
        x = (float)(w - 1);
    if (y < 0.0f)
        y = 0.0f;
    else if (y > (float)(h - 1))
        y = (float)(h - 1);
    int x0 = (int)x;
    int y0 = (int)y;
    int x1 = x0 + 1 < w ? x0 + 1 : x0;
    int y1 = y0 + 1 < h ? y0 + 1 : y0;
    float fx = x - (float)x0;
    float fy = y - (float)y0;
    float v00 = (float)((pixels[(size_t)y0 * w + x0] >> shift) & 0xFFu);
    float v10 = (float)((pixels[(size_t)y0 * w + x1] >> shift) & 0xFFu);
    float v01 = (float)((pixels[(size_t)y1 * w + x0] >> shift) & 0xFFu);
    float v11 = (float)((pixels[(size_t)y1 * w + x1] >> shift) & 0xFFu);
    return (v00 * (1.0f - fx) + v10 * fx) * (1.0f - fy) + (v01 * (1.0f - fx) + v11 * fx) * fy;
}

// 圆角矩形精确 SDF 及单位外法线计算（中心在原点，半宽 hx，半高 hy，圆角 r）。
inline float RoundedBoxSdf(float px, float py, float hx, float hy, float r, float &nx, float &ny) {
    float qx = std::fabs(px) - (hx - r);
    float qy = std::fabs(py) - (hy - r);
    float sx = px >= 0.0f ? 1.0f : -1.0f;
    float sy = py >= 0.0f ? 1.0f : -1.0f;
    if (qx > 0.0f && qy > 0.0f) {
        float len = std::sqrt(qx * qx + qy * qy);
        if (len > 1e-5f) {
            nx = (qx / len) * sx;
            ny = (qy / len) * sy;
        } else {
            nx = 0.70710678f * sx;
            ny = 0.70710678f * sy;
        }
        return len - r;
    }
    if (qx > qy) {
        nx = sx;
        ny = 0.0f;
        return qx - r;
    }
    nx = 0.0f;
    ny = sy;
    return qy - r;
}

void BoxBlurH(const uint32_t *src, uint32_t *dst, int w, int h, int radius) {
    if (radius <= 0) {
        memcpy(dst, src, (size_t)w * h * sizeof(uint32_t));
        return;
    }
    int diam = radius * 2 + 1;
    float inv = 1.0f / (float)diam;
    for (int y = 0; y < h; ++y) {
        const uint32_t *rowIn = src + (size_t)y * w;
        uint32_t *rowOut = dst + (size_t)y * w;
        int sr = 0, sg = 0, sb = 0;
        uint32_t first = rowIn[0];
        uint32_t last = rowIn[w - 1];
        for (int i = -radius; i <= radius; ++i) {
            uint32_t p = i < 0 ? first : (i >= w ? last : rowIn[i]);
            sr += (int)((p >> 16) & 0xFFu);
            sg += (int)((p >> 8) & 0xFFu);
            sb += (int)(p & 0xFFu);
        }
        for (int x = 0; x < w; ++x) {
            rowOut[x] = PackRgb((uint8_t)(sr * inv + 0.5f), (uint8_t)(sg * inv + 0.5f),
                                (uint8_t)(sb * inv + 0.5f));
            int remIdx = x - radius;
            int addIdx = x + radius + 1;
            uint32_t rem = remIdx < 0 ? first : (remIdx >= w ? last : rowIn[remIdx]);
            uint32_t add = addIdx < 0 ? first : (addIdx >= w ? last : rowIn[addIdx]);
            sr += (int)((add >> 16) & 0xFFu) - (int)((rem >> 16) & 0xFFu);
            sg += (int)((add >> 8) & 0xFFu) - (int)((rem >> 8) & 0xFFu);
            sb += (int)(add & 0xFFu) - (int)(rem & 0xFFu);
        }
    }
}

void BoxBlurV(const uint32_t *src, uint32_t *dst, int w, int h, int radius) {
    if (radius <= 0) {
        memcpy(dst, src, (size_t)w * h * sizeof(uint32_t));
        return;
    }
    int diam = radius * 2 + 1;
    float inv = 1.0f / (float)diam;
    for (int x = 0; x < w; ++x) {
        int sr = 0, sg = 0, sb = 0;
        uint32_t first = src[x];
        uint32_t last = src[(size_t)(h - 1) * w + x];
        for (int i = -radius; i <= radius; ++i) {
            uint32_t p = i < 0 ? first : (i >= h ? last : src[(size_t)i * w + x]);
            sr += (int)((p >> 16) & 0xFFu);
            sg += (int)((p >> 8) & 0xFFu);
            sb += (int)(p & 0xFFu);
        }
        for (int y = 0; y < h; ++y) {
            dst[(size_t)y * w + x] = PackRgb((uint8_t)(sr * inv + 0.5f), (uint8_t)(sg * inv + 0.5f),
                                             (uint8_t)(sb * inv + 0.5f));
            int remIdx = y - radius;
            int addIdx = y + radius + 1;
            uint32_t rem = remIdx < 0 ? first : (remIdx >= h ? last : src[(size_t)remIdx * w + x]);
            uint32_t add = addIdx < 0 ? first : (addIdx >= h ? last : src[(size_t)addIdx * w + x]);
            sr += (int)((add >> 16) & 0xFFu) - (int)((rem >> 16) & 0xFFu);
            sg += (int)((add >> 8) & 0xFFu) - (int)((rem >> 8) & 0xFFu);
            sb += (int)(add & 0xFFu) - (int)(rem & 0xFFu);
        }
    }
}

void AddRoundedPath(Gdiplus::GraphicsPath &path, float x, float y, float w, float h, float r) {
    float maxR = std::min(w, h) * 0.5f;
    r = std::clamp(r, 0.0f, maxR);
    float d = r * 2.0f;
    if (d < 0.5f) {
        path.AddRectangle(Gdiplus::RectF(x, y, w, h));
        return;
    }
    path.AddArc(x, y, d, d, 180.0f, 90.0f);
    path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
    path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

// 4x4 Bayer 有序抖动矩阵，消除平滑空间渐变中的 8bit 色带。
static constexpr int kBayer4[16] = {0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5};

// 在 32bpp DIBSection 上创建临时 GDI+ Graphics（零拷贝包裹像素缓冲）。
bool WithGraphics(PixelSurface &surface, const std::function<void(Gdiplus::Graphics &)> &fn) {
    if (!surface.valid())
        return false;
    Gdiplus::Bitmap bmp(surface.width(), surface.height(), surface.width() * 4, PixelFormat32bppPARGB,
                        reinterpret_cast<BYTE *>(surface.pixels()));
    Gdiplus::Graphics g(&bmp);
    if (g.GetLastStatus() != Gdiplus::Ok)
        return false;
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
    fn(g);
    return true;
}

} // namespace

ThemeMode ParseThemeMode(const std::wstring &value) {
    std::wstring lower;
    lower.reserve(value.size());
    for (wchar_t c : value) {
        if (c >= L'A' && c <= L'Z')
            lower.push_back((wchar_t)(c - L'A' + L'a'));
        else if (c != L' ' && c != L'\t' && c != L'\r' && c != L'\n')
            lower.push_back(c);
    }
    if (lower == L"light")
        return ThemeMode::Light;
    if (lower == L"dark")
        return ThemeMode::Dark;
    return ThemeMode::Auto;
}

std::wstring ThemeModeString(ThemeMode mode) {
    switch (mode) {
    case ThemeMode::Light:
        return L"light";
    case ThemeMode::Dark:
        return L"dark";
    default:
        return L"auto";
    }
}

bool SystemPrefersDarkTheme() {
    DWORD val = 1;
    DWORD size = sizeof(val);
    LONG rc = RegGetValueW(HKEY_CURRENT_USER,
                           L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                           L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &val, &size);
    if (rc == ERROR_SUCCESS)
        return val == 0;
    return false;
}

bool ResolveDarkTheme(ThemeMode mode) {
    if (mode == ThemeMode::Dark)
        return true;
    if (mode == ThemeMode::Light)
        return false;
    return SystemPrefersDarkTheme();
}

GdiplusSession::GdiplusSession() {
    std::lock_guard<std::mutex> guard(gdiplusMutex);
    if (gdiplusRefCount == 0) {
        Gdiplus::GdiplusStartupInput input;
        if (Gdiplus::GdiplusStartup(&gdiplusToken, &input, nullptr) == Gdiplus::Ok) {
            gdiplusRefCount = 1;
            active_ = true;
        }
    } else {
        ++gdiplusRefCount;
        active_ = true;
    }
}

GdiplusSession::~GdiplusSession() {
    if (!active_)
        return;
    std::lock_guard<std::mutex> guard(gdiplusMutex);
    if (gdiplusRefCount > 0) {
        --gdiplusRefCount;
        if (gdiplusRefCount == 0 && gdiplusToken) {
            Gdiplus::GdiplusShutdown(gdiplusToken);
            gdiplusToken = 0;
        }
    }
    active_ = false;
}

GlassPalette MakeGlassPalette(bool dark) {
    GlassPalette p;
    p.dark = dark;
    if (!dark) {
        p.captionColor = RGB(234, 241, 251);
        p.captionTextColor = RGB(20, 25, 36);
        p.borderColor = RGB(198, 214, 236);

        p.bgTop = ColorArgb::From(255, 232, 240, 252);
        p.bgMid = ColorArgb::From(255, 226, 236, 250);
        p.bgBottom = ColorArgb::From(255, 238, 234, 250);

        // 天青蓝、薰衣草紫、薄荷冰青、珠光浅粉（适度增强饱和度与弥散，凸显折射边缘）
        p.orbColors[0] = ColorArgb::From(255, 108, 178, 255);
        p.orbAlphas[0] = 0.48f;
        p.orbColors[1] = ColorArgb::From(255, 178, 140, 255);
        p.orbAlphas[1] = 0.40f;
        p.orbColors[2] = ColorArgb::From(255, 98, 222, 212);
        p.orbAlphas[2] = 0.38f;
        p.orbColors[3] = ColorArgb::From(255, 255, 178, 208);
        p.orbAlphas[3] = 0.32f;

        p.glassTint = ColorArgb::From(148, 255, 255, 255);
        p.glassTintElevated = ColorArgb::From(168, 255, 255, 255);
        p.glassTintInset = ColorArgb::From(132, 238, 243, 251);
        p.glassSpecular = ColorArgb::From(255, 255, 255, 255);
        p.glassRimTop = ColorArgb::From(242, 255, 255, 255);
        p.glassRimBottom = ColorArgb::From(142, 208, 226, 248);
        p.glassDivider = ColorArgb::From(38, 28, 44, 72);
        p.shadowColor = ColorArgb::From(48, 34, 54, 96);

        p.ink = ColorArgb::From(255, 20, 25, 36);
        p.muted = ColorArgb::From(255, 82, 94, 116);
        p.subtle = ColorArgb::From(255, 110, 122, 144);
        p.disabledInk = ColorArgb::From(255, 136, 148, 168);

        p.accent = ColorArgb::From(255, 0, 122, 255);
        p.accentHover = ColorArgb::From(255, 22, 138, 255);
        p.accentPress = ColorArgb::From(255, 0, 98, 214);
        p.accentGlow = ColorArgb::From(120, 0, 122, 255);

        p.success = ColorArgb::From(255, 52, 199, 89);
        p.warning = ColorArgb::From(255, 245, 148, 0);
        p.danger = ColorArgb::From(255, 232, 54, 48);
        p.dangerTint = ColorArgb::From(42, 255, 59, 48);

        p.focusRing = ColorArgb::From(158, 0, 122, 255);
        p.controlFill = ColorArgb::From(162, 255, 255, 255);
        p.controlFillHover = ColorArgb::From(208, 255, 255, 255);
        p.controlFillPress = ColorArgb::From(192, 228, 237, 252);
        p.controlFillDisabled = ColorArgb::From(118, 224, 232, 245);

        p.toggleOffTrack = ColorArgb::From(122, 118, 132, 156);
        p.toggleOnStart = ColorArgb::From(255, 42, 192, 82);
        p.toggleOnEnd = ColorArgb::From(255, 62, 214, 102);
        p.toggleKnob = ColorArgb::From(255, 255, 255, 255);

        p.toastBg = ColorArgb::From(228, 255, 255, 255);
        p.toastRim = ColorArgb::From(244, 255, 255, 255);
        p.inputCenterBg = ColorArgb::From(255, 246, 249, 253);
    } else {
        p.captionColor = RGB(10, 15, 27);
        p.captionTextColor = RGB(244, 247, 253);
        p.borderColor = RGB(56, 72, 104);

        p.bgTop = ColorArgb::From(255, 9, 14, 26);
        p.bgMid = ColorArgb::From(255, 13, 22, 40);
        p.bgBottom = ColorArgb::From(255, 10, 16, 30);

        // 深海极光蔚蓝、靛紫、冷青、微玫（提高层次感，避免深色玻璃发灰发闷）
        p.orbColors[0] = ColorArgb::From(255, 36, 128, 255);
        p.orbAlphas[0] = 0.42f;
        p.orbColors[1] = ColorArgb::From(255, 138, 86, 255);
        p.orbAlphas[1] = 0.36f;
        p.orbColors[2] = ColorArgb::From(255, 24, 206, 220);
        p.orbAlphas[2] = 0.30f;
        p.orbColors[3] = ColorArgb::From(255, 224, 82, 158);
        p.orbAlphas[3] = 0.23f;

        p.glassTint = ColorArgb::From(104, 22, 33, 54);
        p.glassTintElevated = ColorArgb::From(122, 28, 42, 68);
        p.glassTintInset = ColorArgb::From(142, 9, 14, 26);
        p.glassSpecular = ColorArgb::From(255, 232, 242, 255);
        p.glassRimTop = ColorArgb::From(132, 238, 246, 255);
        p.glassRimBottom = ColorArgb::From(54, 146, 182, 240);
        p.glassDivider = ColorArgb::From(46, 212, 228, 255);
        p.shadowColor = ColorArgb::From(118, 0, 2, 10);

        p.ink = ColorArgb::From(255, 246, 248, 253);
        p.muted = ColorArgb::From(255, 176, 188, 210);
        p.subtle = ColorArgb::From(255, 144, 158, 182);
        p.disabledInk = ColorArgb::From(255, 106, 118, 140);

        p.accent = ColorArgb::From(255, 10, 132, 255);
        p.accentHover = ColorArgb::From(255, 42, 152, 255);
        p.accentPress = ColorArgb::From(255, 0, 108, 224);
        p.accentGlow = ColorArgb::From(142, 10, 132, 255);

        p.success = ColorArgb::From(255, 48, 209, 88);
        p.warning = ColorArgb::From(255, 255, 159, 10);
        p.danger = ColorArgb::From(255, 255, 69, 58);
        p.dangerTint = ColorArgb::From(54, 255, 69, 58);

        p.focusRing = ColorArgb::From(182, 42, 152, 255);
        p.controlFill = ColorArgb::From(92, 52, 70, 104);
        p.controlFillHover = ColorArgb::From(130, 72, 94, 138);
        p.controlFillPress = ColorArgb::From(146, 40, 56, 86);
        p.controlFillDisabled = ColorArgb::From(62, 34, 46, 70);

        p.toggleOffTrack = ColorArgb::From(122, 86, 102, 130);
        p.toggleOnStart = ColorArgb::From(255, 40, 198, 84);
        p.toggleOnEnd = ColorArgb::From(255, 60, 222, 106);
        p.toggleKnob = ColorArgb::From(255, 248, 251, 255);

        p.toastBg = ColorArgb::From(220, 24, 36, 58);
        p.toastRim = ColorArgb::From(134, 222, 238, 255);
        p.inputCenterBg = ColorArgb::From(255, 16, 24, 40);
    }
    return p;
}

void ApplyWindowDwmStyle(HWND hwnd, const GlassPalette &pal) {
    if (!hwnd || !IsWindow(hwnd))
        return;
    HMODULE dwm = GetModuleHandleW(L"dwmapi.dll");
    bool loaded = false;
    if (!dwm) {
        dwm = LoadLibraryW(L"dwmapi.dll");
        loaded = dwm != nullptr;
    }
    if (!dwm)
        return;
    auto setAttr = reinterpret_cast<DwmSetWindowAttributeFn>(GetProcAddress(dwm, "DwmSetWindowAttribute"));
    if (setAttr) {
        BOOL darkMode = pal.dark ? TRUE : FALSE;
        setAttr(hwnd, kDwmwaUseImmersiveDarkMode, &darkMode, sizeof(darkMode));
        DWORD corner = kDwmwcpRound;
        setAttr(hwnd, kDwmwaWindowCornerPreference, &corner, sizeof(corner));
        COLORREF caption = pal.captionColor;
        setAttr(hwnd, kDwmwaCaptionColor, &caption, sizeof(caption));
        COLORREF text = pal.captionTextColor;
        setAttr(hwnd, kDwmwaTextColor, &text, sizeof(text));
        COLORREF border = pal.borderColor;
        setAttr(hwnd, kDwmwaBorderColor, &border, sizeof(border));
    }
    if (loaded)
        FreeLibrary(dwm);
}

PixelSurface::~PixelSurface() {
    Release();
}

PixelSurface::PixelSurface(PixelSurface &&other) noexcept
    : dc_(other.dc_), bitmap_(other.bitmap_), oldBitmap_(other.oldBitmap_), pixels_(other.pixels_),
      width_(other.width_), height_(other.height_) {
    other.dc_ = nullptr;
    other.bitmap_ = nullptr;
    other.oldBitmap_ = nullptr;
    other.pixels_ = nullptr;
    other.width_ = 0;
    other.height_ = 0;
}

PixelSurface &PixelSurface::operator=(PixelSurface &&other) noexcept {
    if (this != &other) {
        Release();
        dc_ = other.dc_;
        bitmap_ = other.bitmap_;
        oldBitmap_ = other.oldBitmap_;
        pixels_ = other.pixels_;
        width_ = other.width_;
        height_ = other.height_;
        other.dc_ = nullptr;
        other.bitmap_ = nullptr;
        other.oldBitmap_ = nullptr;
        other.pixels_ = nullptr;
        other.width_ = 0;
        other.height_ = 0;
    }
    return *this;
}

bool PixelSurface::Resize(HDC referenceDc, int width, int height) {
    if (width <= 0 || height <= 0 || width > 4096 || height > 4096) {
        Release();
        return false;
    }
    if (valid() && width_ == width && height_ == height)
        return true;
    Release();
    dc_ = CreateCompatibleDC(referenceDc);
    if (!dc_)
        return false;
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = width;
    bmi.bmiHeader.biHeight = -height; // top-down
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = nullptr;
    bitmap_ = CreateDIBSection(referenceDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bitmap_ || !bits) {
        Release();
        return false;
    }
    oldBitmap_ = SelectObject(dc_, bitmap_);
    pixels_ = static_cast<uint32_t *>(bits);
    width_ = width;
    height_ = height;
    return true;
}

void PixelSurface::Release() {
    if (dc_ && oldBitmap_) {
        SelectObject(dc_, oldBitmap_);
        oldBitmap_ = nullptr;
    }
    if (bitmap_) {
        DeleteObject(bitmap_);
        bitmap_ = nullptr;
    }
    if (dc_) {
        DeleteDC(dc_);
        dc_ = nullptr;
    }
    pixels_ = nullptr;
    width_ = 0;
    height_ = 0;
}

void PixelSurface::MakeOpaque() {
    if (!pixels_ || width_ <= 0 || height_ <= 0)
        return;
    size_t count = (size_t)width_ * (size_t)height_;
    for (size_t i = 0; i < count; ++i)
        pixels_[i] |= 0xFF000000u;
}

void RenderSpatialBackdrop(PixelSurface &surface, const GlassPalette &pal, float phase, float parallaxX,
                           float parallaxY, float dpiScale) {
    if (!surface.valid())
        return;
    const int w = surface.width();
    const int h = surface.height();
    uint32_t *dst = surface.pixels();

    float driftX = std::sin(phase) * 0.025f + parallaxX * 0.02f;
    float driftY = std::cos(phase * 0.8f) * 0.02f + parallaxY * 0.02f;

    // 4 颗大半径高弥散氛围光晕球，让玻璃后方呈现丰富的色彩折射与空间景深层次。
    struct Orb {
        float cx, cy, rx, ry;
        float r, g, b, alpha;
    };
    const float maxDim = (float)std::max(w, h);
    Orb orbs[4] = {
        {w * (0.16f + driftX), h * (0.18f + driftY), maxDim * 0.46f, maxDim * 0.38f,
         (float)pal.orbColors[0].r, (float)pal.orbColors[0].g, (float)pal.orbColors[0].b, pal.orbAlphas[0]},
        {w * (0.84f - driftX * 0.8f), h * (0.20f - driftY * 0.6f), maxDim * 0.44f, maxDim * 0.40f,
         (float)pal.orbColors[1].r, (float)pal.orbColors[1].g, (float)pal.orbColors[1].b, pal.orbAlphas[1]},
        {w * (0.74f + driftX * 0.6f), h * (0.80f + driftY * 0.7f), maxDim * 0.48f, maxDim * 0.40f,
         (float)pal.orbColors[2].r, (float)pal.orbColors[2].g, (float)pal.orbColors[2].b, pal.orbAlphas[2]},
        {w * (0.20f - driftX * 0.5f), h * (0.78f - driftY * 0.8f), maxDim * 0.40f, maxDim * 0.34f,
         (float)pal.orbColors[3].r, (float)pal.orbColors[3].g, (float)pal.orbColors[3].b, pal.orbAlphas[3]},
    };
    float invRx2[4], invRy2[4];
    for (int k = 0; k < 4; ++k) {
        invRx2[k] = 1.0f / std::max(1.0f, orbs[k].rx * orbs[k].rx);
        invRy2[k] = 1.0f / std::max(1.0f, orbs[k].ry * orbs[k].ry);
    }

    // 额外一颗微妙的柔光斜带，模拟玻璃后的空间天光散射，增强边缘折射识别度。
    float ribbonAmp = pal.dark ? 0.11f : 0.16f;
    float ribbonSigma = std::max(40.0f, 120.0f * dpiScale);
    float invRibbon2 = 1.0f / (ribbonSigma * ribbonSigma);

    const float invW = 1.0f / (float)std::max(1, w);
    const float invH = 1.0f / (float)std::max(1, h);

    for (int y = 0; y < h; ++y) {
        float fy = (float)y * invH;
        // 纵向三段平滑底色渐变
        ColorArgb baseCol =
            fy < 0.5f ? LerpColor(pal.bgTop, pal.bgMid, fy * 2.0f)
                      : LerpColor(pal.bgMid, pal.bgBottom, (fy - 0.5f) * 2.0f);
        int bayerRow = (y & 3) * 4;
        uint32_t *row = dst + (size_t)y * w;

        for (int x = 0; x < w; ++x) {
            float fx = (float)x * invW;
            // 轻微横向明暗变化
            float sideTint = (fx - 0.5f) * (pal.dark ? 5.0f : 7.0f);
            float r = (float)baseCol.r + sideTint;
            float g = (float)baseCol.g + sideTint * 0.6f;
            float b = (float)baseCol.b - sideTint * 0.8f;

            for (int k = 0; k < 4; ++k) {
                float dx = (float)x - orbs[k].cx;
                float dy = (float)y - orbs[k].cy;
                float d2 = dx * dx * invRx2[k] + dy * dy * invRy2[k];
                if (d2 < 3.6f) {
                    float wgt = std::exp(-d2 * 1.45f) * orbs[k].alpha;
                    float inv = 1.0f - wgt;
                    r = r * inv + orbs[k].r * wgt;
                    g = g * inv + orbs[k].g * wgt;
                    b = b * inv + orbs[k].b * wgt;
                }
            }

            // 斜向柔光弧带（穿过卡片区域边缘，凸显玻璃透镜折射与色散）
            float bandDist = (fx * 0.85f + fy * 0.55f - 0.68f) * maxDim * 0.55f;
            float bandWave = std::sin(fx * 5.2f - fy * 2.1f) * 48.0f * dpiScale;
            float bd = bandDist - bandWave;
            float bandW = std::exp(-bd * bd * invRibbon2) * ribbonAmp;
            if (bandW > 0.002f) {
                float rr = pal.dark ? 88.0f : 255.0f;
                float rg = pal.dark ? 156.0f : 255.0f;
                float rb = pal.dark ? 255.0f : 255.0f;
                float inv = 1.0f - bandW;
                r = r * inv + rr * bandW;
                g = g * inv + rg * bandW;
                b = b * inv + rb * bandW;
            }

            // 4x4 有序抖动消除渐变条带
            float dither = ((float)kBayer4[bayerRow + (x & 3)] / 16.0f - 0.5f) * 0.9f;
            row[x] = PackRgb(ClampByte(r + dither), ClampByte(g + dither), ClampByte(b + dither));
        }
    }
}

void BlurSurfaceFast(const PixelSurface &src, PixelSurface &dst, int radius) {
    if (!src.valid())
        return;
    const int w = src.width();
    const int h = src.height();
    if (!dst.valid() || dst.width() != w || dst.height() != h) {
        if (!dst.Resize(src.dc(), w, h))
            return;
    }
    if (radius <= 0) {
        memcpy(dst.pixels(), src.pixels(), (size_t)w * h * sizeof(uint32_t));
        return;
    }
    radius = std::min(radius, std::min(w, h) / 2);
    if (radius <= 0) {
        memcpy(dst.pixels(), src.pixels(), (size_t)w * h * sizeof(uint32_t));
        return;
    }
    // 3-pass 分离盒式滤波逼近高质量高斯核。
    int r1 = std::max(1, (int)(radius * 0.62f));
    int r2 = std::max(1, (int)(radius * 0.56f));
    int r3 = std::max(1, (int)(radius * 0.52f));
    std::vector<uint32_t> tmp((size_t)w * h);
    const uint32_t *in = src.pixels();
    uint32_t *out = dst.pixels();
    BoxBlurH(in, tmp.data(), w, h, r1);
    BoxBlurV(tmp.data(), out, w, h, r1);
    BoxBlurH(out, tmp.data(), w, h, r2);
    BoxBlurV(tmp.data(), out, w, h, r2);
    BoxBlurH(out, tmp.data(), w, h, r3);
    BoxBlurV(tmp.data(), out, w, h, r3);
}

void CompositeGlassPanel(PixelSurface &target, const PixelSurface &sharpBackdrop,
                         const PixelSurface &blurredBackdrop, const RECT &bounds, const GlassPanelStyle &style,
                         const GlassPalette &pal) {
    if (!target.valid() || !sharpBackdrop.valid() || !blurredBackdrop.valid())
        return;
    const int tw = target.width();
    const int th = target.height();
    if (sharpBackdrop.width() != tw || sharpBackdrop.height() != th || blurredBackdrop.width() != tw ||
        blurredBackdrop.height() != th)
        return;

    const float bx = (float)bounds.left;
    const float by = (float)bounds.top;
    const float bw = (float)(bounds.right - bounds.left);
    const float bh = (float)(bounds.bottom - bounds.top);
    if (bw < 2.0f || bh < 2.0f)
        return;

    const float scale = std::max(0.5f, style.dpiScale);
    const float cx = bx + bw * 0.5f;
    const float cy = by + bh * 0.5f;
    const float hx = bw * 0.5f;
    const float hy = bh * 0.5f;
    const float rad = std::clamp(style.radius, 0.0f, std::min(hx, hy));

    const float shadowSpread = std::max(0.0f, style.shadowSpread * scale);
    const float shadowOffY = style.shadowOffsetY * scale;
    const float focusPad = style.focusT > 0.005f ? 5.0f * scale : 0.0f;
    const float margin = std::ceil(std::max(shadowSpread + std::fabs(shadowOffY) + 2.0f, focusPad + 3.0f));

    int minX = std::max(0, (int)std::floor(bx - margin));
    int maxX = std::min(tw - 1, (int)std::ceil(bounds.right + margin));
    int minY = std::max(0, (int)std::floor(by - margin));
    int maxY = std::min(th - 1, (int)std::ceil(bounds.bottom + margin));

    const uint32_t *sharpPx = sharpBackdrop.pixels();
    const uint32_t *blurPx = blurredBackdrop.pixels();
    uint32_t *dstPx = target.pixels();

    const float refractAmp = style.refractPx * scale * (1.0f + style.hoverT * 0.14f - style.pressT * 0.22f);
    const float bevelW = std::max(2.0f, style.bevelPx * scale);
    const float dispAmp = style.dispersionPx * scale * (1.0f + style.hoverT * 0.18f);
    const float tintBaseA = ((float)style.tint.a / 255.0f) * style.tintStrength;
    const float tintA = Clamp01(tintBaseA + style.hoverT * (pal.dark ? 0.06f : 0.08f) - style.pressT * 0.03f);
    const float tintR = (float)style.tint.r;
    const float tintG = (float)style.tint.g;
    const float tintB = (float)style.tint.b;

    const float shadowBaseA = ((float)pal.shadowColor.a / 255.0f) * style.shadowOpacity *
                              (1.0f + style.hoverT * 0.18f - style.pressT * 0.30f);
    const float shR = (float)pal.shadowColor.r;
    const float shG = (float)pal.shadowColor.g;
    const float shB = (float)pal.shadowColor.b;

    const float rimTopA = ((float)pal.glassRimTop.a / 255.0f) * style.rimStrength;
    const float rimBotA = ((float)pal.glassRimBottom.a / 255.0f) * style.rimStrength;
    const float specR = (float)pal.glassSpecular.r;
    const float specG = (float)pal.glassSpecular.g;
    const float specB = (float)pal.glassSpecular.b;

    const float glowRadius = std::max(60.0f * scale, std::min(bw, bh) * 1.15f);
    const float invGlowR2 = 1.0f / (glowRadius * glowRadius);
    const float borderGlowRadius = std::max(45.0f * scale, 110.0f * scale);
    const float invBorderGlowR2 = 1.0f / (borderGlowRadius * borderGlowRadius);

    const float invH = 1.0f / std::max(1.0f, bh);
    const float invW = 1.0f / std::max(1.0f, bw);
    const ColorArgb focusColor = style.useCustomFocusColor ? style.customFocusColor : pal.focusRing;
    const float focusRingOuter = 3.2f * scale;
    const float focusAlpha = Clamp01(style.focusT) * ((float)focusColor.a / 255.0f);
    const float rimThickness = std::max(1.0f, 1.15f * scale);
    const float invShadowSpread = shadowSpread > 0.1f ? 1.0f / shadowSpread : 0.0f;

    for (int y = minY; y <= maxY; ++y) {
        float py = ((float)y + 0.5f) - cy;
        float relY = ((float)y - by) * invH;
        uint32_t *row = dstPx + (size_t)y * tw;

        for (int x = minX; x <= maxX; ++x) {
            float px = ((float)x + 0.5f) - cx;
            float relX = ((float)x - bx) * invW;
            float nx = 0.0f, ny = 0.0f;
            float d = RoundedBoxSdf(px, py, hx, hy, rad, nx, ny);

            // 1. 面板外部：双层柔和景深阴影 + 焦点/警戒光环
            if (d >= 0.5f) {
                if (style.shadowOpacity > 0.005f && !style.inset && shadowSpread > 0.1f) {
                    float snx = 0.0f, sny = 0.0f;
                    float sd = RoundedBoxSdf(px, py - shadowOffY, hx, hy, rad, snx, sny);
                    if (sd >= -1.0f && sd < shadowSpread) {
                        float t = Clamp01(1.0f - sd * invShadowSpread);
                        float ambient = t * t * t * 0.68f;
                        // 紧致底部接触影
                        float contactT = Clamp01(1.0f - sd / std::max(2.0f, shadowSpread * 0.36f));
                        float contact = contactT * contactT * 0.42f;
                        float sa = Clamp01((ambient + contact) * shadowBaseA);
                        BlendPixel(row[x], shR, shG, shB, sa);
                    }
                }
                if (focusAlpha > 0.005f && d < focusRingOuter + 1.0f) {
                    float ringCov = Clamp01(focusRingOuter + 0.5f - d) * Clamp01(d - 0.1f);
                    BlendPixel(row[x], (float)focusColor.r, (float)focusColor.g, (float)focusColor.b,
                               ringCov * focusAlpha);
                }
                continue;
            }

            // 2. 边缘抗锯齿覆盖（同时让外部阴影平滑过渡到面板下方）
            float edgeCov = Clamp01(0.5f - d);
            if (edgeCov < 0.999f && style.shadowOpacity > 0.005f && !style.inset && shadowSpread > 0.1f) {
                float snx = 0.0f, sny = 0.0f;
                float sd = RoundedBoxSdf(px, py - shadowOffY, hx, hy, rad, snx, sny);
                if (sd >= -1.0f && sd < shadowSpread) {
                    float t = Clamp01(1.0f - sd * invShadowSpread);
                    BlendPixel(row[x], shR, shG, shB, t * t * t * 0.68f * shadowBaseA);
                }
            }

            float sr = 0.0f, sg = 0.0f, sb = 0.0f;

            // 3. 真实光学折射采样：玻璃斜面边缘弯折背景光线 + 微弱色散
            float depth = -d; // 面板内部为正
            if (depth < bevelW && refractAmp > 0.01f && !style.inset) {
                float edgeFactor = 1.0f - depth / bevelW;
                // 三次曲线模拟凸透镜厚边弯曲
                float bend = edgeFactor * edgeFactor * (0.45f + 0.55f * edgeFactor);
                float shiftX = -nx * refractAmp * bend;
                float shiftY = -ny * refractAmp * bend;
                float sampleX = (float)x + shiftX;
                float sampleY = (float)y + shiftY;

                float br = 0.0f, bg = 0.0f, bb = 0.0f;
                SampleBilinear(blurPx, tw, th, sampleX, sampleY, br, bg, bb);

                if (dispAmp > 0.05f && edgeFactor > 0.12f) {
                    float dx = -nx * dispAmp * edgeFactor;
                    float dy = -ny * dispAmp * edgeFactor;
                    float rr = SampleChannelBilinear(sharpPx, tw, th, sampleX + dx, sampleY + dy, 16);
                    float gg = SampleChannelBilinear(sharpPx, tw, th, sampleX, sampleY, 8);
                    float bbSharp = SampleChannelBilinear(sharpPx, tw, th, sampleX - dx, sampleY - dy, 0);
                    float sharpMix = style.blurSharpMix * edgeFactor;
                    sr = Lerp(br, rr, sharpMix);
                    sg = Lerp(bg, gg, sharpMix);
                    sb = Lerp(bb, bbSharp, sharpMix);
                } else {
                    sr = br;
                    sg = bg;
                    sb = bb;
                }
                // 边缘微亮内反射（折射聚焦光环）
                float caustics = edgeFactor * edgeFactor * (pal.dark ? 18.0f : 14.0f) *
                                 (0.55f + 0.45f * std::max(0.0f, -ny * 0.7f - nx * 0.4f));
                sr += caustics;
                sg += caustics;
                sb += caustics * 1.05f;
            } else {
                uint32_t bp = blurPx[(size_t)y * tw + x];
                sr = (float)((bp >> 16) & 0xFFu);
                sg = (float)((bp >> 8) & 0xFFu);
                sb = (float)(bp & 0xFFu);
            }

            // 4. 玻璃本体着染
            float invT = 1.0f - tintA;
            sr = sr * invT + tintR * tintA;
            sg = sg * invT + tintG * tintA;
            sb = sb * invT + tintB * tintA;

            // 5. 顶部天光镜面高光与底部微弱回弹光（或凹陷槽顶部内阴影）
            if (style.inset) {
                if (depth < 5.0f * scale) {
                    float inShade = (1.0f - depth / (5.0f * scale)) * (ny < 0.0f ? 1.0f : 0.35f) *
                                    (pal.dark ? 0.32f : 0.08f);
                    sr *= (1.0f - inShade);
                    sg *= (1.0f - inShade);
                    sb *= (1.0f - inShade);
                }
            } else {
                if (style.topSheen > 0.005f && relY < 0.45f) {
                    float sheenT = 1.0f - relY / 0.45f;
                    float sheenA = sheenT * sheenT * style.topSheen * (pal.dark ? 0.14f : 0.34f);
                    sr = Lerp(sr, specR, sheenA);
                    sg = Lerp(sg, specG, sheenA);
                    sb = Lerp(sb, specB, sheenA);
                }
                if (style.bottomBounce > 0.005f && relY > 0.72f) {
                    float bT = (relY - 0.72f) / 0.28f;
                    float bA = bT * bT * style.bottomBounce * (pal.dark ? 0.08f : 0.16f);
                    sr = Lerp(sr, specR, bA);
                    sg = Lerp(sg, specG, bA);
                    sb = Lerp(sb, specB, bA);
                }
                // 左上角斜向晶面微弱反光，提升苹果 Liquid Glass 立体厚边质感。
                if (style.topSheen > 0.05f && relX < 0.75f && relY < 0.75f) {
                    float diag = std::max(0.0f, 1.0f - (relX * 0.62f + relY * 0.92f));
                    float crystalA = diag * diag * style.topSheen * (pal.dark ? 0.085f : 0.14f);
                    sr = Lerp(sr, specR, crystalA);
                    sg = Lerp(sg, specG, crystalA);
                    sb = Lerp(sb, specB, crystalA);
                }
                // 次级内高光（Inner Specular Highlight）：模拟玻璃厚边内侧二次折射亮线。
                if (depth > rimThickness && depth <= rimThickness + 2.4f * scale) {
                    float innerT = 1.0f - (depth - rimThickness) / (2.4f * scale);
                    float lightUp = Clamp01(0.40f - ny * 0.65f - nx * 0.22f);
                    float innerA = innerT * lightUp * style.rimStrength * (pal.dark ? 0.16f : 0.24f);
                    sr = Lerp(sr, specR, innerA);
                    sg = Lerp(sg, specG, innerA);
                    sb = Lerp(sb, specB, innerA);
                }
            }

            // 6. 动态光标追光高光（鼠标滑过玻璃时产生的实时反射）
            float cursorDist2 = 1e20f;
            if (style.cursorActive && style.cursorGlowStrength > 0.005f) {
                float dx = (float)x - style.cursorX;
                float dy = (float)y - style.cursorY;
                cursorDist2 = dx * dx + dy * dy;
                float glowW = std::exp(-cursorDist2 * invGlowR2) * style.cursorGlowStrength *
                              (pal.dark ? 0.14f : 0.20f) * (0.45f + 0.55f * style.hoverT);
                if (glowW > 0.002f) {
                    sr = Lerp(sr, specR, glowW);
                    sg = Lerp(sg, specG, glowW);
                    sb = Lerp(sb, specB, glowW);
                }
            }

            // 7. 菲涅尔镜面描边（顶部迎光更亮，底部柔和，并响应鼠标追光）
            if (depth <= rimThickness + 0.8f) {
                float rimMask = Clamp01(1.0f - std::max(0.0f, depth - rimThickness * 0.65f) / 1.15f);
                float lightDir = Clamp01(0.55f - ny * 0.55f - nx * 0.18f);
                float rimA = Lerp(rimBotA, rimTopA, lightDir);
                ColorArgb edgeCol = LerpColor(pal.glassRimBottom, pal.glassRimTop, lightDir);
                if (style.useCustomEdge) {
                    edgeCol = LerpColor(edgeCol, style.customEdge, 0.72f);
                    rimA = std::max(rimA, (float)style.customEdge.a / 255.0f * 0.85f);
                }
                if (style.cursorActive && cursorDist2 < borderGlowRadius * borderGlowRadius * 3.0f) {
                    float boost = std::exp(-cursorDist2 * invBorderGlowR2) * 0.55f;
                    rimA = Clamp01(rimA + boost);
                    edgeCol = LerpColor(edgeCol, pal.glassSpecular, boost * 0.7f);
                }
                if (style.focusT > 0.01f) {
                    edgeCol = LerpColor(edgeCol, focusColor, Clamp01(style.focusT) * 0.8f);
                    rimA = std::max(rimA, Clamp01(style.focusT) * 0.9f);
                }
                float fa = rimMask * rimA;
                sr = Lerp(sr, (float)edgeCol.r, fa);
                sg = Lerp(sg, (float)edgeCol.g, fa);
                sb = Lerp(sb, (float)edgeCol.b, fa);
            }

            BlendPixel(row[x], sr, sg, sb, edgeCov);
        }
    }
}

void DrawAccentBar(PixelSurface &target, const RECT &bounds, float radius, ColorArgb topColor,
                   ColorArgb bottomColor, ColorArgb glowColor, float glowStrength, float dpiScale) {
    WithGraphics(target, [&](Gdiplus::Graphics &g) {
        float x = (float)bounds.left;
        float y = (float)bounds.top;
        float w = (float)(bounds.right - bounds.left);
        float h = (float)(bounds.bottom - bounds.top);
        if (glowStrength > 0.01f) {
            for (int layer = 3; layer >= 1; --layer) {
                float pad = (float)layer * 2.2f * dpiScale;
                Gdiplus::GraphicsPath gp;
                AddRoundedPath(gp, x - pad, y - pad * 0.4f, w + pad * 2.0f, h + pad * 0.8f, radius + pad);
                Gdiplus::SolidBrush br(ToGp(glowColor, glowStrength * (0.28f / (float)layer)));
                g.FillPath(&br, &gp);
            }
        }
        Gdiplus::GraphicsPath bar;
        AddRoundedPath(bar, x, y, w, h, radius);
        Gdiplus::LinearGradientBrush grad(Gdiplus::PointF(x, y), Gdiplus::PointF(x, y + h), ToGp(topColor),
                                          ToGp(bottomColor));
        g.FillPath(&grad, &bar);
    });
}

void DrawOpticalDivider(PixelSurface &target, int x1, int x2, int y, ColorArgb color, float alphaScale) {
    if (!target.valid() || y < 0 || y >= target.height())
        return;
    int sx = std::max(0, x1);
    int ex = std::min(target.width(), x2);
    uint32_t *row = target.pixels() + (size_t)y * target.width();
    float a = ((float)color.a / 255.0f) * Clamp01(alphaScale);
    for (int x = sx; x < ex; ++x)
        BlendPixel(row[x], (float)color.r, (float)color.g, (float)color.b, a);
}

void DrawSoftHighlightRect(PixelSurface &target, const RECT &bounds, float radius, ColorArgb color,
                           float alphaScale) {
    if (alphaScale <= 0.005f)
        return;
    WithGraphics(target, [&](Gdiplus::Graphics &g) {
        Gdiplus::GraphicsPath path;
        AddRoundedPath(path, (float)bounds.left, (float)bounds.top, (float)(bounds.right - bounds.left),
                       (float)(bounds.bottom - bounds.top), radius);
        Gdiplus::SolidBrush br(ToGp(color, alphaScale));
        g.FillPath(&br, &path);
    });
}

void DrawShimmerProgressBar(PixelSurface &target, const RECT &bounds, float radius, float phase,
                            const GlassPalette &pal, float dpiScale) {
    WithGraphics(target, [&](Gdiplus::Graphics &g) {
        float x = (float)bounds.left;
        float y = (float)bounds.top;
        float w = (float)(bounds.right - bounds.left);
        float h = (float)(bounds.bottom - bounds.top);
        Gdiplus::GraphicsPath track;
        AddRoundedPath(track, x, y, w, h, radius);
        ColorArgb trackCol = pal.dark ? ColorArgb::From(70, 255, 255, 255) : ColorArgb::From(36, 0, 122, 255);
        Gdiplus::SolidBrush trackBr(ToGp(trackCol));
        g.FillPath(&trackBr, &track);

        g.SetClip(&track);
        float segW = std::max(40.0f * dpiScale, w * 0.34f);
        float t = std::fmod(phase * 0.65f, 1.0f);
        float segX = x - segW + (w + segW * 2.0f) * t;
        Gdiplus::LinearGradientBrush shine(
            Gdiplus::PointF(segX, y), Gdiplus::PointF(segX + segW, y), ToGp(pal.accent, 0.0f),
            ToGp(pal.accent, 0.0f));
        Gdiplus::Color colors[3] = {ToGp(pal.accent, 0.0f), ToGp(pal.accentHover, 0.95f),
                                    ToGp(pal.accent, 0.0f)};
        Gdiplus::REAL pos[3] = {0.0f, 0.5f, 1.0f};
        shine.SetInterpolationColors(colors, pos, 3);
        g.FillRectangle(&shine, segX, y, segW, h);
        g.ResetClip();
    });
}

void DrawVectorIcon(PixelSurface &target, VectorIconKind kind, const RECT &bounds, ColorArgb color,
                    float strokeWidth, float angleDeg) {
    WithGraphics(target, [&](Gdiplus::Graphics &g) {
        float x = (float)bounds.left;
        float y = (float)bounds.top;
        float w = (float)(bounds.right - bounds.left);
        float h = (float)(bounds.bottom - bounds.top);
        float s = std::min(w, h);
        float cx = x + w * 0.5f;
        float cy = y + h * 0.5f;

        Gdiplus::GraphicsState state = g.Save();
        if (std::fabs(angleDeg) > 0.01f) {
            g.TranslateTransform(cx, cy);
            g.RotateTransform(angleDeg);
            g.TranslateTransform(-cx, -cy);
        }

        Gdiplus::Pen pen(ToGp(color), strokeWidth);
        pen.SetStartCap(Gdiplus::LineCapRound);
        pen.SetEndCap(Gdiplus::LineCapRound);
        pen.SetLineJoin(Gdiplus::LineJoinRound);
        Gdiplus::SolidBrush brush(ToGp(color));

        switch (kind) {
        case VectorIconKind::Lock: {
            float bw = s * 0.62f, bh = s * 0.46f;
            Gdiplus::GraphicsPath body;
            AddRoundedPath(body, cx - bw * 0.5f, cy - s * 0.04f, bw, bh, s * 0.12f);
            g.FillPath(&brush, &body);
            float sw = s * 0.36f, sh = s * 0.38f;
            g.DrawArc(&pen, cx - sw * 0.5f, cy - s * 0.36f, sw, sh, 180.0f, 180.0f);
            g.DrawLine(&pen, cx - sw * 0.5f, cy - s * 0.17f, cx - sw * 0.5f, cy - s * 0.02f);
            g.DrawLine(&pen, cx + sw * 0.5f, cy - s * 0.17f, cx + sw * 0.5f, cy - s * 0.02f);
            break;
        }
        case VectorIconKind::ShieldCheck: {
            Gdiplus::PointF pts[5] = {
                {cx, cy - s * 0.40f},
                {cx + s * 0.34f, cy - s * 0.26f},
                {cx + s * 0.30f, cy + s * 0.10f},
                {cx, cy + s * 0.40f},
                {cx - s * 0.30f, cy + s * 0.10f},
            };
            Gdiplus::PointF pts6[6] = {pts[0], pts[1], pts[2], pts[3], pts[4],
                                       {cx - s * 0.34f, cy - s * 0.26f}};
            g.DrawPolygon(&pen, pts6, 6);
            g.DrawLine(&pen, cx - s * 0.14f, cy + s * 0.02f, cx - s * 0.03f, cy + s * 0.13f);
            g.DrawLine(&pen, cx - s * 0.03f, cy + s * 0.13f, cx + s * 0.16f, cy - s * 0.09f);
            break;
        }
        case VectorIconKind::SparklesUpdate: {
            g.DrawLine(&pen, cx, cy + s * 0.24f, cx, cy - s * 0.28f);
            g.DrawLine(&pen, cx - s * 0.20f, cy - s * 0.08f, cx, cy - s * 0.28f);
            g.DrawLine(&pen, cx + s * 0.20f, cy - s * 0.08f, cx, cy - s * 0.28f);
            g.DrawArc(&pen, cx - s * 0.34f, cy - s * 0.34f, s * 0.68f, s * 0.68f, 35.0f, 110.0f);
            break;
        }
        case VectorIconKind::AlertTriangle: {
            Gdiplus::PointF pts[3] = {
                {cx, cy - s * 0.36f}, {cx + s * 0.38f, cy + s * 0.32f}, {cx - s * 0.38f, cy + s * 0.32f}};
            g.DrawPolygon(&pen, pts, 3);
            g.DrawLine(&pen, cx, cy - s * 0.12f, cx, cy + s * 0.09f);
            float dot = strokeWidth * 1.1f;
            g.FillEllipse(&brush, cx - dot * 0.5f, cy + s * 0.17f - dot * 0.5f, dot, dot);
            break;
        }
        case VectorIconKind::Folder: {
            Gdiplus::GraphicsPath p;
            float left = cx - s * 0.38f, top = cy - s * 0.28f;
            float fw = s * 0.76f, fh = s * 0.56f;
            p.AddLine(left + s * 0.08f, top, left + s * 0.30f, top);
            p.AddLine(left + s * 0.30f, top, left + s * 0.39f, top + s * 0.10f);
            p.AddLine(left + s * 0.39f, top + s * 0.10f, left + fw - s * 0.08f, top + s * 0.10f);
            p.AddArc(left + fw - s * 0.16f, top + s * 0.10f, s * 0.16f, s * 0.16f, 270.0f, 90.0f);
            p.AddArc(left + fw - s * 0.16f, top + fh - s * 0.16f, s * 0.16f, s * 0.16f, 0.0f, 90.0f);
            p.AddArc(left, top + fh - s * 0.16f, s * 0.16f, s * 0.16f, 90.0f, 90.0f);
            p.AddArc(left, top, s * 0.16f, s * 0.16f, 180.0f, 90.0f);
            p.CloseFigure();
            g.DrawPath(&pen, &p);
            break;
        }
        case VectorIconKind::FolderOpen: {
            // 左下为简洁文件夹主体，右上角为外跳打开箭头，清晰区分“路径标识”与“打开目录”。
            float left = cx - s * 0.38f, top = cy - s * 0.22f;
            float fw = s * 0.66f, fh = s * 0.52f;
            Gdiplus::GraphicsPath p;
            p.AddLine(left + s * 0.07f, top, left + s * 0.24f, top);
            p.AddLine(left + s * 0.24f, top, left + s * 0.32f, top + s * 0.09f);
            p.AddLine(left + s * 0.32f, top + s * 0.09f, left + s * 0.44f, top + s * 0.09f);
            p.AddLine(left + fw, top + fh * 0.46f, left + fw, top + fh - s * 0.07f);
            p.AddArc(left + fw - s * 0.14f, top + fh - s * 0.14f, s * 0.14f, s * 0.14f, 0.0f, 90.0f);
            p.AddArc(left, top + fh - s * 0.14f, s * 0.14f, s * 0.14f, 90.0f, 90.0f);
            p.AddArc(left, top, s * 0.14f, s * 0.14f, 180.0f, 90.0f);
            p.CloseFigure();
            g.DrawPath(&pen, &p);
            float ax1 = cx + s * 0.02f, ay1 = cy - s * 0.02f;
            float ax2 = cx + s * 0.36f, ay2 = cy - s * 0.36f;
            g.DrawLine(&pen, ax1, ay1, ax2, ay2);
            g.DrawLine(&pen, ax2 - s * 0.20f, ay2, ax2, ay2);
            g.DrawLine(&pen, ax2, ay2, ax2, ay2 + s * 0.20f);
            break;
        }
        case VectorIconKind::Copy: {
            Gdiplus::GraphicsPath back, front;
            AddRoundedPath(back, cx - s * 0.12f, cy - s * 0.34f, s * 0.44f, s * 0.50f, s * 0.08f);
            g.DrawPath(&pen, &back);
            AddRoundedPath(front, cx - s * 0.32f, cy - s * 0.16f, s * 0.44f, s * 0.50f, s * 0.08f);
            g.DrawPath(&pen, &front);
            break;
        }
        case VectorIconKind::Check: {
            g.DrawLine(&pen, cx - s * 0.28f, cy + s * 0.02f, cx - s * 0.06f, cy + s * 0.24f);
            g.DrawLine(&pen, cx - s * 0.06f, cy + s * 0.24f, cx + s * 0.30f, cy - s * 0.20f);
            break;
        }
        case VectorIconKind::Refresh: {
            float rad = s * 0.32f;
            g.DrawArc(&pen, cx - rad, cy - rad, rad * 2.0f, rad * 2.0f, -28.0f, 282.0f);
            // 沿圆弧终点切线方向精确构建箭头双翼，保证小尺寸下清晰对称。
            float endRad = (-28.0f) * (Pi / 180.0f);
            float ax = cx + std::cos(endRad) * rad;
            float ay = cy + std::sin(endRad) * rad;
            float head = s * 0.18f;
            g.DrawLine(&pen, ax, ay, ax - head * 0.18f, ay - head * 0.98f);
            g.DrawLine(&pen, ax, ay, ax - head * 0.98f, ay - head * 0.22f);
            break;
        }
        case VectorIconKind::EyeOpen:
        case VectorIconKind::EyeClosed: {
            Gdiplus::GraphicsPath eye;
            eye.AddBezier(cx - s * 0.38f, cy, cx - s * 0.20f, cy - s * 0.28f, cx + s * 0.20f,
                          cy - s * 0.28f, cx + s * 0.38f, cy);
            eye.AddBezier(cx + s * 0.38f, cy, cx + s * 0.20f, cy + s * 0.28f, cx - s * 0.20f,
                          cy + s * 0.28f, cx - s * 0.38f, cy);
            g.DrawPath(&pen, &eye);
            float pr = s * 0.12f;
            g.DrawEllipse(&pen, cx - pr, cy - pr, pr * 2.0f, pr * 2.0f);
            if (kind == VectorIconKind::EyeClosed)
                g.DrawLine(&pen, cx - s * 0.30f, cy + s * 0.30f, cx + s * 0.30f, cy - s * 0.30f);
            break;
        }
        case VectorIconKind::Sun: {
            float pr = s * 0.18f;
            g.DrawEllipse(&pen, cx - pr, cy - pr, pr * 2.0f, pr * 2.0f);
            for (int i = 0; i < 8; ++i) {
                float a = (float)i * (Pi * 0.25f);
                g.DrawLine(&pen, cx + std::cos(a) * s * 0.28f, cy + std::sin(a) * s * 0.28f,
                           cx + std::cos(a) * s * 0.38f, cy + std::sin(a) * s * 0.38f);
            }
            break;
        }
        case VectorIconKind::Moon: {
            Gdiplus::GraphicsPath moon;
            moon.AddArc(cx - s * 0.32f, cy - s * 0.32f, s * 0.64f, s * 0.64f, 40.0f, 260.0f);
            moon.AddArc(cx - s * 0.10f, cy - s * 0.30f, s * 0.46f, s * 0.46f, 260.0f, -200.0f);
            moon.CloseFigure();
            g.DrawPath(&pen, &moon);
            break;
        }
        case VectorIconKind::ThemeAuto: {
            float pr = s * 0.33f;
            g.DrawEllipse(&pen, cx - pr, cy - pr, pr * 2.0f, pr * 2.0f);
            Gdiplus::GraphicsPath half;
            half.AddPie(cx - pr, cy - pr, pr * 2.0f, pr * 2.0f, 90.0f, 180.0f);
            g.FillPath(&brush, &half);
            break;
        }
        case VectorIconKind::CapsLock: {
            Gdiplus::PointF arrow[7] = {
                {cx, cy - s * 0.34f},
                {cx + s * 0.30f, cy - s * 0.02f},
                {cx + s * 0.14f, cy - s * 0.02f},
                {cx + s * 0.14f, cy + s * 0.16f},
                {cx - s * 0.14f, cy + s * 0.16f},
                {cx - s * 0.14f, cy - s * 0.02f},
                {cx - s * 0.30f, cy - s * 0.02f},
            };
            g.DrawPolygon(&pen, arrow, 7);
            g.DrawLine(&pen, cx - s * 0.16f, cy + s * 0.30f, cx + s * 0.16f, cy + s * 0.30f);
            break;
        }
        case VectorIconKind::Info: {
            float pr = s * 0.34f;
            g.DrawEllipse(&pen, cx - pr, cy - pr, pr * 2.0f, pr * 2.0f);
            g.DrawLine(&pen, cx, cy - s * 0.04f, cx, cy + s * 0.18f);
            float dot = strokeWidth * 1.1f;
            g.FillEllipse(&brush, cx - dot * 0.5f, cy - s * 0.17f - dot * 0.5f, dot, dot);
            break;
        }
        case VectorIconKind::Wrench: {
            g.DrawLine(&pen, cx - s * 0.28f, cy + s * 0.28f, cx + s * 0.10f, cy - s * 0.10f);
            g.DrawArc(&pen, cx - s * 0.04f, cy - s * 0.36f, s * 0.40f, s * 0.40f, 195.0f, 250.0f);
            break;
        }
        }
        g.Restore(state);
    });
}

void DrawGlassButton(PixelSurface &target, const PixelSurface &sharpBackdrop,
                     const PixelSurface &blurredBackdrop, const RECT &bounds, const std::wstring &label,
                     HFONT font, const GlassButtonVisual &vis, const GlassPalette &pal, bool withIcon,
                     VectorIconKind icon, float iconAngleDeg) {
    RECT r = bounds;
    float pressOffset = vis.pressT * 1.4f * vis.dpiScale;
    int shrink = (int)(vis.pressT * 1.2f * vis.dpiScale + 0.5f);
    InflateRect(&r, -shrink, -shrink);
    OffsetRect(&r, 0, (int)(pressOffset + 0.5f));
    if (r.right <= r.left + 2 || r.bottom <= r.top + 2)
        return;

    ColorArgb textCol = pal.ink;
    if (vis.kind == GlassButtonKind::Primary && !vis.disabled) {
        // Apple 液态蓝晶体主按钮：带柔和外发光、顶部镜面反射弧与光标高光。
        WithGraphics(target, [&](Gdiplus::Graphics &g) {
            float x = (float)r.left;
            float y = (float)r.top;
            float w = (float)(r.right - r.left);
            float h = (float)(r.bottom - r.top);
            float rad = std::clamp(vis.radius, 0.0f, std::min(w, h) * 0.5f);

            // 蓝色氛围光晕阴影
            float glowBase = (0.34f + vis.hoverT * 0.18f - vis.pressT * 0.15f);
            for (int layer = 3; layer >= 1; --layer) {
                float pad = (float)layer * 2.8f * vis.dpiScale;
                float oy = (3.5f + (float)layer * 1.5f) * vis.dpiScale;
                Gdiplus::GraphicsPath sp;
                AddRoundedPath(sp, x - pad * 0.5f, y + oy - pad * 0.25f, w + pad, h + pad * 0.5f,
                               rad + pad * 0.4f);
                Gdiplus::SolidBrush sb(ToGp(pal.accentGlow, glowBase / (float)(layer * 1.55f)));
                g.FillPath(&sb, &sp);
            }

            if (vis.focusT > 0.01f) {
                float fpad = 3.2f * vis.dpiScale;
                Gdiplus::GraphicsPath fp;
                AddRoundedPath(fp, x - fpad, y - fpad, w + fpad * 2.0f, h + fpad * 2.0f, rad + fpad);
                Gdiplus::Pen fpen(ToGp(pal.focusRing, vis.focusT), 2.2f * vis.dpiScale);
                g.DrawPath(&fpen, &fp);
            }

            ColorArgb cTop = LerpColor(LerpColor(pal.accent, ColorArgb::From(255, 56, 162, 255), 0.28f),
                                       pal.accentHover, vis.hoverT);
            ColorArgb cBot = LerpColor(pal.accentPress, pal.accent, 0.35f + vis.hoverT * 0.25f);
            cTop = LerpColor(cTop, pal.accentPress, vis.pressT * 0.65f);
            cBot = LerpColor(cBot, pal.accentPress, vis.pressT * 0.65f);

            Gdiplus::GraphicsPath body;
            AddRoundedPath(body, x, y, w, h, rad);
            Gdiplus::LinearGradientBrush grad(Gdiplus::PointF(x, y), Gdiplus::PointF(x, y + h), ToGp(cTop),
                                              ToGp(cBot));
            g.FillPath(&grad, &body);

            // 顶部液态高光反射弧（柔和羽化至中部，避免横向接缝）
            g.SetClip(&body);
            float glossH = h * 0.68f;
            Gdiplus::LinearGradientBrush glossBr(
                Gdiplus::PointF(x, y), Gdiplus::PointF(x, y + glossH),
                Gdiplus::Color(0, 255, 255, 255), Gdiplus::Color(0, 255, 255, 255));
            Gdiplus::Color glossCols[3] = {
                Gdiplus::Color(ClampByte((82.0f + vis.hoverT * 26.0f) * (1.0f - vis.pressT * 0.4f)), 255, 255,
                               255),
                Gdiplus::Color(ClampByte((28.0f + vis.hoverT * 10.0f) * (1.0f - vis.pressT * 0.4f)), 255, 255,
                               255),
                Gdiplus::Color(0, 255, 255, 255)};
            Gdiplus::REAL glossPos[3] = {0.0f, 0.42f, 1.0f};
            glossBr.SetInterpolationColors(glossCols, glossPos, 3);
            g.FillRectangle(&glossBr, x, y, w, glossH);

            if (vis.cursorActive && vis.hoverT > 0.02f) {
                float gr = std::max(45.0f * vis.dpiScale, w * 0.55f);
                Gdiplus::GraphicsPath glowP;
                glowP.AddEllipse(vis.cursorX - gr, vis.cursorY - gr, gr * 2.0f, gr * 2.0f);
                Gdiplus::PathGradientBrush pgb(&glowP);
                pgb.SetCenterColor(Gdiplus::Color(ClampByte(68.0f * vis.hoverT), 255, 255, 255));
                Gdiplus::Color edgeC(0, 255, 255, 255);
                int cnt = 1;
                pgb.SetSurroundColors(&edgeC, &cnt);
                g.FillPath(&pgb, &glowP);
            }
            g.ResetClip();

            // 精致白透玻璃描边
            Gdiplus::Pen rim(Gdiplus::Color(115, 255, 255, 255), std::max(1.0f, 1.0f * vis.dpiScale));
            g.DrawPath(&rim, &body);
        });
        textCol = ColorArgb::From(255, 255, 255, 255);
    } else if (vis.kind == GlassButtonKind::IconOnly) {
        if (vis.hoverT > 0.01f || vis.pressT > 0.01f || vis.focusT > 0.01f || vis.active) {
            GlassPanelStyle gs;
            gs.radius = vis.radius;
            gs.refractPx = 4.0f;
            gs.bevelPx = 8.0f;
            gs.dispersionPx = 0.4f;
            gs.tint = vis.active ? pal.controlFillHover : pal.controlFill;
            gs.tintStrength = std::clamp(0.4f + vis.hoverT * 0.65f + (vis.active ? 0.5f : 0.0f), 0.0f, 1.0f);
            gs.shadowOpacity = 0.0f;
            gs.topSheen = 0.25f;
            gs.rimStrength = 0.55f + vis.hoverT * 0.35f;
            gs.hoverT = vis.hoverT;
            gs.pressT = vis.pressT;
            gs.focusT = vis.focusT;
            gs.cursorX = vis.cursorX;
            gs.cursorY = vis.cursorY;
            gs.cursorActive = vis.cursorActive;
            gs.dpiScale = vis.dpiScale;
            CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, r, gs, pal);
        }
        textCol = vis.disabled ? pal.disabledInk : (vis.active ? pal.accent : pal.muted);
    } else {
        GlassPanelStyle gs;
        gs.radius = vis.radius;
        gs.refractPx = vis.disabled ? 0.0f : (vis.kind == GlassButtonKind::Pill ? 5.5f : 7.5f);
        gs.bevelPx = vis.kind == GlassButtonKind::Pill ? 10.0f : 13.0f;
        gs.dispersionPx = vis.disabled ? 0.0f : 0.85f;
        gs.shadowOffsetY = vis.kind == GlassButtonKind::Pill ? 2.5f : 4.5f;
        gs.shadowSpread = vis.kind == GlassButtonKind::Pill ? 8.0f : 12.0f;
        gs.shadowOpacity = vis.disabled ? 0.22f : (vis.kind == GlassButtonKind::Pill ? 0.45f : 0.65f);
        gs.topSheen = vis.disabled ? 0.06f : 0.36f;
        gs.bottomBounce = vis.disabled ? 0.0f : 0.14f;
        gs.rimStrength = vis.disabled ? 0.40f : 0.85f;
        gs.hoverT = vis.disabled ? 0.0f : vis.hoverT;
        gs.pressT = vis.disabled ? 0.0f : vis.pressT;
        gs.focusT = vis.disabled ? 0.0f : vis.focusT;
        gs.cursorX = vis.cursorX;
        gs.cursorY = vis.cursorY;
        gs.cursorActive = !vis.disabled && vis.cursorActive;
        gs.dpiScale = vis.dpiScale;

        if (vis.disabled) {
            gs.tint = pal.controlFillDisabled;
            textCol = pal.disabledInk;
        } else if (vis.active) {
            gs.tint = pal.dark ? ColorArgb::From(175, 42, 136, 255) : ColorArgb::From(225, 255, 255, 255);
            gs.useCustomEdge = true;
            gs.customEdge = pal.dark ? ColorArgb::From(140, 120, 196, 255) : ColorArgb::From(160, 0, 122, 255);
            textCol = pal.dark ? ColorArgb::From(255, 255, 255, 255) : pal.accent;
        } else if (vis.kind == GlassButtonKind::DangerHover && vis.hoverT > 0.02f) {
            gs.tint = LerpColor(pal.controlFill, pal.dangerTint, vis.hoverT * 0.95f);
            gs.useCustomEdge = true;
            gs.customEdge = LerpColor(pal.glassRimTop, pal.danger, vis.hoverT * 0.55f);
            textCol = LerpColor(pal.ink, pal.danger, vis.hoverT);
        } else {
            gs.tint = LerpColor(pal.controlFill, pal.controlFillHover, vis.hoverT);
            gs.tint = LerpColor(gs.tint, pal.controlFillPress, vis.pressT);
            textCol = pal.ink;
        }
        CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, r, gs, pal);
    }

    if (withIcon && label.empty()) {
        int iconSz = (int)(std::min(r.right - r.left, r.bottom - r.top) * 0.52f);
        int ix = (r.left + r.right - iconSz) / 2;
        int iy = (r.top + r.bottom - iconSz) / 2;
        RECT ir{ix, iy, ix + iconSz, iy + iconSz};
        DrawVectorIcon(target, icon, ir, textCol, std::max(1.4f, 1.6f * vis.dpiScale), iconAngleDeg);
        return;
    }

    if (withIcon && !label.empty()) {
        int textW = MeasureTextWidth(target.dc(), label, font);
        int iconSz = (int)(17.0f * vis.dpiScale + 0.5f);
        int gap = (int)(5.5f * vis.dpiScale + 0.5f);
        int totalW = iconSz + gap + textW;
        int startX = (r.left + r.right - totalW) / 2;
        int iy = (r.top + r.bottom - iconSz) / 2;
        RECT ir{startX, iy, startX + iconSz, iy + iconSz};
        DrawVectorIcon(target, icon, ir, textCol, std::max(1.45f, 1.7f * vis.dpiScale), iconAngleDeg);
        RECT tr{startX + iconSz + gap, r.top, r.right - 2, r.bottom};
        target.MakeOpaque();
        DrawClearTypeText(target.dc(), label, tr, font, textCol.ToColorRef(),
                          DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        return;
    }

    if (!label.empty()) {
        target.MakeOpaque();
        DrawClearTypeText(target.dc(), label, r, font, textCol.ToColorRef(),
                          DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

void DrawAppleToggle(PixelSurface &target, const RECT &bounds, float knobT, float pressT, float hoverT,
                     float focusT, bool disabled, const GlassPalette &pal, float dpiScale) {
    knobT = Clamp01(knobT);
    pressT = Clamp01(pressT);
    hoverT = Clamp01(hoverT);
    focusT = Clamp01(focusT);

    WithGraphics(target, [&](Gdiplus::Graphics &g) {
        float x = (float)bounds.left;
        float y = (float)bounds.top;
        float w = (float)(bounds.right - bounds.left);
        float h = (float)(bounds.bottom - bounds.top);
        float rad = h * 0.5f;
        float alpha = disabled ? 0.45f : 1.0f;

        if (focusT > 0.01f && !disabled) {
            float fp = 3.0f * dpiScale;
            Gdiplus::GraphicsPath fpath;
            AddRoundedPath(fpath, x - fp, y - fp, w + fp * 2.0f, h + fp * 2.0f, rad + fp);
            Gdiplus::Pen fpen(ToGp(pal.focusRing, focusT), 2.0f * dpiScale);
            g.DrawPath(&fpen, &fpath);
        }

        Gdiplus::GraphicsPath track;
        AddRoundedPath(track, x, y, w, h, rad);

        // 轨道渐变：关闭为柔和灰玻璃，开启为 Apple 翡翠绿液态渐变
        if (knobT > 0.02f && !disabled) {
            float glowPad = (pal.dark ? 4.2f : 2.6f) * dpiScale;
            Gdiplus::GraphicsPath glowP;
            AddRoundedPath(glowP, x - glowPad, y - glowPad * 0.65f, w + glowPad * 2.0f,
                           h + glowPad * 1.45f, rad + glowPad);
            Gdiplus::SolidBrush glowBr(ToGp(pal.success, knobT * (pal.dark ? 0.20f : 0.12f)));
            g.FillPath(&glowBr, &glowP);
        }
        ColorArgb offCol = LerpColor(pal.toggleOffTrack,
                                     pal.dark ? ColorArgb::From(145, 108, 122, 148)
                                              : ColorArgb::From(142, 102, 116, 138),
                                     hoverT * 0.6f);
        ColorArgb cStart = LerpColor(offCol, pal.toggleOnStart, knobT);
        ColorArgb cEnd = LerpColor(offCol, pal.toggleOnEnd, knobT);
        Gdiplus::LinearGradientBrush tbr(Gdiplus::PointF(x, y), Gdiplus::PointF(x + w, y + h),
                                         ToGp(cStart, alpha), ToGp(cEnd, alpha));
        g.FillPath(&tbr, &track);

        // 轨道内顶部柔和光带
        g.SetClip(&track);
        Gdiplus::GraphicsPath shine;
        AddRoundedPath(shine, x + 1.0f, y + 1.0f, w - 2.0f, h * 0.46f, rad * 0.8f);
        Gdiplus::LinearGradientBrush sbr(Gdiplus::PointF(x, y), Gdiplus::PointF(x, y + h * 0.46f),
                                         Gdiplus::Color(ClampByte((52.0f + knobT * 26.0f) * alpha), 255, 255,
                                                        255),
                                         Gdiplus::Color(0, 255, 255, 255));
        g.FillPath(&sbr, &shine);
        g.ResetClip();

        // 精致玻璃外沿线
        Gdiplus::Pen border(Gdiplus::Color(ClampByte((pal.dark ? 70.0f : 56.0f) * alpha), 255, 255, 255),
                            std::max(1.0f, 0.9f * dpiScale));
        g.DrawPath(&border, &track);

        // 滑块：iOS 26 果冻横向拉伸动画
        float pad = 2.5f * dpiScale;
        float knobH = h - pad * 2.0f;
        float stretch = pressT * 6.0f * dpiScale;
        float knobW = knobH + stretch;
        float travel = w - pad * 2.0f - knobW;
        float kx = x + pad + travel * knobT;
        float ky = y + pad;

        // 滑块双层柔和投影
        Gdiplus::GraphicsPath ksh1, ksh2;
        AddRoundedPath(ksh1, kx, ky + 1.8f * dpiScale, knobW, knobH, knobH * 0.5f);
        Gdiplus::SolidBrush sb1(Gdiplus::Color(ClampByte((pal.dark ? 82.0f : 42.0f) * alpha), 0, 0, 0));
        g.FillPath(&sb1, &ksh1);
        AddRoundedPath(ksh2, kx, ky + 0.8f * dpiScale, knobW, knobH, knobH * 0.5f);
        Gdiplus::SolidBrush sb2(Gdiplus::Color(ClampByte((pal.dark ? 54.0f : 26.0f) * alpha), 0, 0, 0));
        g.FillPath(&sb2, &ksh2);

        Gdiplus::GraphicsPath knob;
        AddRoundedPath(knob, kx, ky, knobW, knobH, knobH * 0.5f);
        Gdiplus::LinearGradientBrush kbr(
            Gdiplus::PointF(kx, ky), Gdiplus::PointF(kx, ky + knobH),
            Gdiplus::Color(ClampByte(255.0f * alpha), 255, 255, 255),
            Gdiplus::Color(ClampByte(242.0f * alpha), 236, 241, 248));
        g.FillPath(&kbr, &knob);
        // 滑块顶部极细白透镜面描边，增强果冻立体感。
        Gdiplus::Pen knobRim(Gdiplus::Color(ClampByte((pal.dark ? 165.0f : 205.0f) * alpha), 255, 255, 255),
                             std::max(0.8f, 0.9f * dpiScale));
        g.DrawPath(&knobRim, &knob);
    });
}

void DrawStatusPill(PixelSurface &target, const PixelSurface &sharpBackdrop,
                    const PixelSurface &blurredBackdrop, const RECT &bounds, const std::wstring &text,
                    HFONT font, ColorArgb dotColor, ColorArgb tintColor, bool pulsing, float phase,
                    const GlassPalette &pal, float dpiScale) {
    float h = (float)(bounds.bottom - bounds.top);
    GlassPanelStyle gs;
    gs.radius = h * 0.5f;
    gs.refractPx = 4.0f;
    gs.bevelPx = 8.0f;
    gs.dispersionPx = 0.45f;
    gs.tint = tintColor;
    gs.tintStrength = 1.0f;
    gs.shadowOpacity = 0.25f;
    gs.shadowOffsetY = 2.0f;
    gs.shadowSpread = 6.0f;
    gs.topSheen = 0.30f;
    gs.rimStrength = 0.72f;
    gs.useCustomEdge = true;
    gs.customEdge = ColorArgb::From(pal.dark ? 88 : 72, dotColor.r, dotColor.g, dotColor.b);
    gs.dpiScale = dpiScale;
    CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, bounds, gs, pal);

    WithGraphics(target, [&](Gdiplus::Graphics &g) {
        float dotR = 3.8f * dpiScale;
        float dcx = (float)bounds.left + 13.0f * dpiScale;
        float dcy = ((float)bounds.top + (float)bounds.bottom) * 0.5f;
        float pulseScale = pulsing ? (0.85f + 0.55f * (0.5f + 0.5f * std::sin(phase * 3.8f))) : 0.65f;
        float haloR = dotR * (1.8f + pulseScale * 0.9f);
        Gdiplus::SolidBrush halo(ToGp(dotColor, pulsing ? 0.28f : 0.20f));
        g.FillEllipse(&halo, dcx - haloR, dcy - haloR, haloR * 2.0f, haloR * 2.0f);
        Gdiplus::SolidBrush core(ToGp(dotColor, 1.0f));
        g.FillEllipse(&core, dcx - dotR, dcy - dotR, dotR * 2.0f, dotR * 2.0f);
    });

    RECT tr{bounds.left + (int)(22.0f * dpiScale + 0.5f), bounds.top,
            bounds.right - (int)(10.0f * dpiScale + 0.5f), bounds.bottom};
    if (tr.right <= tr.left + 2)
        return;
    target.MakeOpaque();
    DrawClearTypeText(target.dc(), text, tr, font, pal.ink.ToColorRef(),
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
}

void DrawGlassBadgeIcon(PixelSurface &target, const PixelSurface &sharpBackdrop,
                        const PixelSurface &blurredBackdrop, const RECT &bounds, float radius,
                        VectorIconKind icon, ColorArgb accentColor, const GlassPalette &pal, float dpiScale) {
    GlassPanelStyle gs;
    gs.radius = radius;
    gs.refractPx = 7.0f;
    gs.bevelPx = 11.0f;
    gs.dispersionPx = 0.85f;
    gs.tint = ColorArgb::From(pal.dark ? 78 : 42, accentColor.r, accentColor.g, accentColor.b);
    gs.useCustomEdge = true;
    gs.customEdge = ColorArgb::From(pal.dark ? 128 : 96, accentColor.r, accentColor.g, accentColor.b);
    gs.shadowOffsetY = 5.0f;
    gs.shadowSpread = 12.0f;
    gs.shadowOpacity = 0.55f;
    gs.dpiScale = dpiScale;
    CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, bounds, gs, pal);

    int pad = (int)((bounds.right - bounds.left) * 0.24f);
    RECT ir{bounds.left + pad, bounds.top + pad, bounds.right - pad, bounds.bottom - pad};
    DrawVectorIcon(target, icon, ir, accentColor, std::max(1.6f, 1.95f * dpiScale));
}

void DrawGlassToast(PixelSurface &target, const PixelSurface &sharpBackdrop,
                    const PixelSurface &blurredBackdrop, const RECT &bounds, const std::wstring &text,
                    HFONT font, VectorIconKind icon, ColorArgb iconColor, float alpha,
                    const GlassPalette &pal, float dpiScale) {
    alpha = Clamp01(alpha);
    if (alpha <= 0.01f)
        return;
    GlassPanelStyle gs;
    gs.radius = (float)(bounds.bottom - bounds.top) * 0.5f;
    gs.refractPx = 7.5f;
    gs.bevelPx = 11.0f;
    gs.dispersionPx = 0.9f;
    gs.tint = pal.toastBg;
    gs.tintStrength = alpha;
    gs.shadowOffsetY = 7.0f;
    gs.shadowSpread = 18.0f;
    gs.shadowOpacity = alpha * 0.95f;
    gs.rimStrength = alpha * 0.9f;
    gs.dpiScale = dpiScale;
    CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, bounds, gs, pal);

    int iconSz = (int)(16.0f * dpiScale + 0.5f);
    int ix = bounds.left + (int)(14.0f * dpiScale + 0.5f);
    int iy = (bounds.top + bounds.bottom - iconSz) / 2;
    RECT ir{ix, iy, ix + iconSz, iy + iconSz};
    DrawVectorIcon(target, icon, ir, ColorArgb::From(ClampByte(255.0f * alpha), iconColor.r, iconColor.g,
                                                     iconColor.b),
                   std::max(1.5f, 1.85f * dpiScale));

    RECT tr{ix + iconSz + (int)(8.0f * dpiScale + 0.5f), bounds.top,
            bounds.right - (int)(14.0f * dpiScale + 0.5f), bounds.bottom};
    target.MakeOpaque();
    if (tr.right <= tr.left + 2 || tr.bottom <= tr.top + 2)
        return;
    int cx1 = std::max(0, (int)tr.left);
    int cy1 = std::max(0, (int)tr.top);
    int cx2 = std::min(target.width(), (int)tr.right);
    int cy2 = std::min(target.height(), (int)tr.bottom);
    std::vector<uint32_t> saved;
    const bool fadeText = alpha < 0.995f && cx2 > cx1 && cy2 > cy1;
    if (fadeText) {
        int bw = cx2 - cx1;
        int bh = cy2 - cy1;
        saved.resize((size_t)bw * (size_t)bh);
        for (int y = 0; y < bh; ++y) {
            memcpy(saved.data() + (size_t)y * (size_t)bw,
                   target.pixels() + (size_t)(cy1 + y) * (size_t)target.width() + cx1,
                   (size_t)bw * sizeof(uint32_t));
        }
    }
    ColorArgb tc = pal.ink;
    DrawClearTypeText(target.dc(), text, tr, font, tc.ToColorRef(),
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (fadeText) {
        // 保留 ClearType 亚像素清晰度，同时让文字随 Toast 同步淡入淡出避免实色残影。
        int bw = cx2 - cx1;
        int bh = cy2 - cy1;
        float inv = 1.0f - alpha;
        for (int y = 0; y < bh; ++y) {
            uint32_t *row = target.pixels() + (size_t)(cy1 + y) * (size_t)target.width() + cx1;
            const uint32_t *bg = saved.data() + (size_t)y * (size_t)bw;
            for (int x = 0; x < bw; ++x) {
                uint32_t s = row[x];
                uint32_t b = bg[x];
                float r = ((s >> 16) & 0xFFu) * alpha + ((b >> 16) & 0xFFu) * inv;
                float g = ((s >> 8) & 0xFFu) * alpha + ((b >> 8) & 0xFFu) * inv;
                float bl = (s & 0xFFu) * alpha + (b & 0xFFu) * inv;
                row[x] = PackRgb(ClampByte(r), ClampByte(g), ClampByte(bl));
            }
        }
        target.MakeOpaque();
    } else {
        target.MakeOpaque();
    }
}

void DrawSegmentedGlassThumb(PixelSurface &target, const PixelSurface &sharpBackdrop,
                             const PixelSurface &blurredBackdrop, const RECT &bounds, float hoverT,
                             float pressT, float focusT, const GlassPalette &pal, float dpiScale) {
    RECT r = bounds;
    int shrink = (int)(pressT * 1.0f * dpiScale + 0.5f);
    InflateRect(&r, -shrink, -shrink);
    if (r.right <= r.left + 2 || r.bottom <= r.top + 2)
        return;
    GlassPanelStyle gs;
    gs.radius = (float)(r.bottom - r.top) * 0.5f;
    gs.refractPx = 6.5f;
    gs.bevelPx = 10.0f;
    gs.dispersionPx = 0.75f;
    gs.tint = pal.dark ? ColorArgb::From(176, 36, 128, 255) : ColorArgb::From(232, 255, 255, 255);
    gs.useCustomEdge = true;
    gs.customEdge = pal.dark ? ColorArgb::From(155, 134, 206, 255) : ColorArgb::From(148, 0, 122, 255);
    gs.shadowOffsetY = 2.5f;
    gs.shadowSpread = 8.0f;
    gs.shadowOpacity = pal.dark ? 0.85f : 0.55f;
    gs.topSheen = 0.44f;
    gs.bottomBounce = 0.16f;
    gs.rimStrength = 0.92f;
    gs.hoverT = hoverT;
    gs.pressT = pressT;
    gs.focusT = focusT;
    gs.dpiScale = dpiScale;
    CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, r, gs, pal);
}

void DrawGlassTooltip(PixelSurface &target, const PixelSurface &sharpBackdrop,
                      const PixelSurface &blurredBackdrop, const RECT &anchor, const std::wstring &text,
                      HFONT font, float alpha, const GlassPalette &pal, float dpiScale) {
    alpha = Clamp01(alpha);
    if (!target.valid() || text.empty() || alpha <= 0.01f)
        return;
    int padX = (int)(10.0f * dpiScale + 0.5f);
    int th = (int)(26.0f * dpiScale + 0.5f);
    int tw = MeasureTextWidth(target.dc(), text, font) + padX * 2;
    tw = std::min(tw, std::max(40, target.width() - (int)(16.0f * dpiScale)));
    int gap = (int)(7.0f * dpiScale + 0.5f);
    int tx = (anchor.left + anchor.right - tw) / 2;
    tx = std::clamp(tx, (int)(8.0f * dpiScale), std::max((int)(8.0f * dpiScale), target.width() - tw - (int)(8.0f * dpiScale)));
    int ty = anchor.top - th - gap + (int)((1.0f - alpha) * 4.0f * dpiScale);
    if (ty < (int)(6.0f * dpiScale))
        ty = anchor.bottom + gap - (int)((1.0f - alpha) * 4.0f * dpiScale);
    RECT box{tx, ty, tx + tw, ty + th};

    GlassPanelStyle gs;
    gs.radius = (float)th * 0.36f;
    gs.refractPx = 5.0f;
    gs.bevelPx = 8.0f;
    gs.dispersionPx = 0.5f;
    gs.tint = pal.toastBg;
    gs.tintStrength = alpha;
    gs.shadowOffsetY = 4.0f;
    gs.shadowSpread = 11.0f;
    gs.shadowOpacity = alpha * 0.85f;
    gs.rimStrength = alpha * 0.9f;
    gs.dpiScale = dpiScale;
    CompositeGlassPanel(target, sharpBackdrop, blurredBackdrop, box, gs, pal);

    RECT tr{box.left + padX, box.top, box.right - padX, box.bottom};
    target.MakeOpaque();
    int cx1 = std::max(0, (int)tr.left);
    int cy1 = std::max(0, (int)tr.top);
    int cx2 = std::min(target.width(), (int)tr.right);
    int cy2 = std::min(target.height(), (int)tr.bottom);
    if (cx2 <= cx1 || cy2 <= cy1)
        return;
    std::vector<uint32_t> saved;
    const bool fadeText = alpha < 0.995f;
    if (fadeText) {
        int bw = cx2 - cx1, bh = cy2 - cy1;
        saved.resize((size_t)bw * (size_t)bh);
        for (int y = 0; y < bh; ++y)
            memcpy(saved.data() + (size_t)y * (size_t)bw,
                   target.pixels() + (size_t)(cy1 + y) * (size_t)target.width() + cx1,
                   (size_t)bw * sizeof(uint32_t));
    }
    DrawClearTypeText(target.dc(), text, tr, font, pal.ink.ToColorRef(),
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (fadeText) {
        int bw = cx2 - cx1, bh = cy2 - cy1;
        float inv = 1.0f - alpha;
        for (int y = 0; y < bh; ++y) {
            uint32_t *row = target.pixels() + (size_t)(cy1 + y) * (size_t)target.width() + cx1;
            const uint32_t *bg = saved.data() + (size_t)y * (size_t)bw;
            for (int x = 0; x < bw; ++x) {
                uint32_t s = row[x], b = bg[x];
                row[x] = PackRgb(ClampByte(((s >> 16) & 0xFFu) * alpha + ((b >> 16) & 0xFFu) * inv),
                                 ClampByte(((s >> 8) & 0xFFu) * alpha + ((b >> 8) & 0xFFu) * inv),
                                 ClampByte((s & 0xFFu) * alpha + (b & 0xFFu) * inv));
            }
        }
        target.MakeOpaque();
    } else {
        target.MakeOpaque();
    }
}

void BlendSurfaces(PixelSurface &dst, const PixelSurface &from, const PixelSurface &to, float t) {
    if (!dst.valid() || !from.valid() || !to.valid())
        return;
    const int w = dst.width(), h = dst.height();
    if (from.width() != w || from.height() != h || to.width() != w || to.height() != h)
        return;
    t = Clamp01(t);
    const size_t count = (size_t)w * (size_t)h;
    if (t <= 0.001f) {
        memcpy(dst.pixels(), from.pixels(), count * sizeof(uint32_t));
        dst.MakeOpaque();
        return;
    }
    if (t >= 0.999f) {
        memcpy(dst.pixels(), to.pixels(), count * sizeof(uint32_t));
        dst.MakeOpaque();
        return;
    }
    const uint32_t *a = from.pixels();
    const uint32_t *b = to.pixels();
    uint32_t *out = dst.pixels();
    const uint32_t wt = (uint32_t)(t * 256.0f + 0.5f);
    const uint32_t wi = 256u - wt;
    for (size_t i = 0; i < count; ++i) {
        uint32_t pa = a[i], pb = b[i];
        uint32_t r = (((pa >> 16) & 0xFFu) * wi + ((pb >> 16) & 0xFFu) * wt) >> 8;
        uint32_t g = (((pa >> 8) & 0xFFu) * wi + ((pb >> 8) & 0xFFu) * wt) >> 8;
        uint32_t bl = ((pa & 0xFFu) * wi + (pb & 0xFFu) * wt) >> 8;
        out[i] = 0xFF000000u | (r << 16) | (g << 8) | bl;
    }
}

void DrawClearTypeText(HDC dc, const std::wstring &text, const RECT &bounds, HFONT font, COLORREF color,
                       UINT flags) {
    if (!dc || text.empty())
        return;
    RECT r = bounds;
    HGDIOBJ oldFont = font ? SelectObject(dc, font) : nullptr;
    SetTextColor(dc, color);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, text.c_str(), -1, &r, flags);
    if (oldFont)
        SelectObject(dc, oldFont);
}

bool SaveSurfaceBmp(const PixelSurface &surface, const std::wstring &path) {
    if (!surface.valid())
        return false;
    int width = surface.width();
    int height = surface.height();
    size_t pixelBytes = (size_t)width * (size_t)height * 4;

    BITMAPINFOHEADER bi{};
    bi.biSize = sizeof(BITMAPINFOHEADER);
    bi.biWidth = width;
    bi.biHeight = -height;
    bi.biPlanes = 1;
    bi.biBitCount = 32;
    bi.biCompression = BI_RGB;

    BITMAPFILEHEADER bf{};
    bf.bfType = 0x4D42;
    bf.bfOffBits = sizeof(bf) + sizeof(bi);
    bf.bfSize = bf.bfOffBits + (DWORD)pixelBytes;

    std::string out;
    out.resize(bf.bfOffBits + pixelBytes);
    memcpy(out.data(), &bf, sizeof(bf));
    memcpy(out.data() + sizeof(bf), &bi, sizeof(bi));
    uint32_t *dst = reinterpret_cast<uint32_t *>(out.data() + bf.bfOffBits);
    const uint32_t *src = surface.pixels();
    size_t count = (size_t)width * (size_t)height;
    for (size_t i = 0; i < count; ++i)
        dst[i] = src[i] | 0xFF000000u;

    return AtomicWrite(path, out);
}

float Damp(float current, float target, float lambda, float dt) {
    if (dt <= 0.0f)
        return current;
    float factor = 1.0f - std::exp(-lambda * dt);
    float next = current + (target - current) * factor;
    if (std::fabs(next - target) < 0.0015f)
        return target;
    return next;
}

int MeasureTextWidth(HDC dc, const std::wstring &text, HFONT font) {
    if (!dc || text.empty())
        return 0;
    HGDIOBJ old = font ? SelectObject(dc, font) : nullptr;
    SIZE sz{};
    GetTextExtentPoint32W(dc, text.c_str(), (int)text.size(), &sz);
    RECT rc{};
    DrawTextW(dc, text.c_str(), (int)text.size(), &rc, DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT);
    if (old)
        SelectObject(dc, old);
    return std::max<int>((int)sz.cx, (int)(rc.right - rc.left));
}

} // namespace bzap::ui
