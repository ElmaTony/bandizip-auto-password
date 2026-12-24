#pragma once
#include <cstdint>
#include <string>
#include <windows.h>

namespace bzap::ui {

enum class ThemeMode { Auto, Light, Dark };

ThemeMode ParseThemeMode(const std::wstring &value);
std::wstring ThemeModeString(ThemeMode mode);
bool SystemPrefersDarkTheme();
bool ResolveDarkTheme(ThemeMode mode);

// 线程安全的 GDI+ 会话作用域，仅在 UI 窗口生命周期内使用，严禁在 DllMain 中创建。
class GdiplusSession {
    bool active_ = false;

  public:
    GdiplusSession();
    ~GdiplusSession();
    GdiplusSession(const GdiplusSession &) = delete;
    GdiplusSession &operator=(const GdiplusSession &) = delete;
    bool IsActive() const {
        return active_;
    }
};

struct ColorArgb {
    uint8_t a = 255, r = 0, g = 0, b = 0;
    static constexpr ColorArgb From(uint8_t alpha, uint8_t red, uint8_t green, uint8_t blue) {
        return {alpha, red, green, blue};
    }
    constexpr COLORREF ToColorRef() const {
        return RGB(r, g, b);
    }
};

inline ColorArgb LerpColor(ColorArgb a, ColorArgb b, float t) {
    if (t < 0.0f)
        t = 0.0f;
    else if (t > 1.0f)
        t = 1.0f;
    auto mix = [t](uint8_t x, uint8_t y) -> uint8_t {
        float v = (float)x + ((float)y - (float)x) * t + 0.5f;
        return v <= 0.0f ? 0 : (v >= 255.0f ? 255 : (uint8_t)v);
    };
    return {mix(a.a, b.a), mix(a.r, b.r), mix(a.g, b.g), mix(a.b, b.b)};
}

struct GlassPalette {
    bool dark = false;
    COLORREF captionColor = RGB(236, 242, 251);
    COLORREF captionTextColor = RGB(22, 27, 38);
    COLORREF borderColor = RGB(214, 224, 240);

    ColorArgb bgTop{};
    ColorArgb bgMid{};
    ColorArgb bgBottom{};

    ColorArgb orbColors[4]{};
    float orbAlphas[4]{};

    ColorArgb glassTint{};
    ColorArgb glassTintElevated{};
    ColorArgb glassTintInset{};
    ColorArgb glassSpecular{};
    ColorArgb glassRimTop{};
    ColorArgb glassRimBottom{};
    ColorArgb glassDivider{};
    ColorArgb shadowColor{};

    ColorArgb ink{};
    ColorArgb muted{};
    ColorArgb subtle{};
    ColorArgb disabledInk{};

    ColorArgb accent{};
    ColorArgb accentHover{};
    ColorArgb accentPress{};
    ColorArgb accentGlow{};

    ColorArgb success{};
    ColorArgb warning{};
    ColorArgb danger{};
    ColorArgb dangerTint{};

    ColorArgb focusRing{};
    ColorArgb controlFill{};
    ColorArgb controlFillHover{};
    ColorArgb controlFillPress{};
    ColorArgb controlFillDisabled{};

    ColorArgb toggleOffTrack{};
    ColorArgb toggleOnStart{};
    ColorArgb toggleOnEnd{};
    ColorArgb toggleKnob{};

    ColorArgb toastBg{};
    ColorArgb toastRim{};
    ColorArgb inputCenterBg{};
};

GlassPalette MakeGlassPalette(bool dark);
void ApplyWindowDwmStyle(HWND hwnd, const GlassPalette &pal);

// 32bpp Top-Down DIBSection 画布，支持快速像素折射合成与 GDI ClearType 文本输出。
class PixelSurface {
    HDC dc_ = nullptr;
    HBITMAP bitmap_ = nullptr;
    HGDIOBJ oldBitmap_ = nullptr;
    uint32_t *pixels_ = nullptr;
    int width_ = 0;
    int height_ = 0;

  public:
    PixelSurface() = default;
    ~PixelSurface();
    PixelSurface(const PixelSurface &) = delete;
    PixelSurface &operator=(const PixelSurface &) = delete;
    PixelSurface(PixelSurface &&other) noexcept;
    PixelSurface &operator=(PixelSurface &&other) noexcept;

    bool Resize(HDC referenceDc, int width, int height);
    void Release();
    void MakeOpaque();

    HDC dc() const {
        return dc_;
    }
    uint32_t *pixels() {
        return pixels_;
    }
    const uint32_t *pixels() const {
        return pixels_;
    }
    int width() const {
        return width_;
    }
    int height() const {
        return height_;
    }
    bool valid() const {
        return dc_ != nullptr && bitmap_ != nullptr && pixels_ != nullptr && width_ > 0 && height_ > 0;
    }
};

// 生成带有大半径氛围光晕球和有序抖动防色带的空间底布。
void RenderSpatialBackdrop(PixelSurface &surface, const GlassPalette &pal, float phase = 0.0f,
                           float parallaxX = 0.0f, float parallaxY = 0.0f, float dpiScale = 1.0f);

// 3-Pass 分离式快速近似高斯模糊，O(W*H)，支持任意半径。
void BlurSurfaceFast(const PixelSurface &src, PixelSurface &dst, int radius);

struct GlassPanelStyle {
    float radius = 20.0f;
    float refractPx = 11.0f;
    float bevelPx = 18.0f;
    float dispersionPx = 1.35f;
    ColorArgb tint{};
    float tintStrength = 1.0f;
    float blurSharpMix = 0.22f; // 边缘折射带内清晰底布的混合比例
    float topSheen = 0.34f;
    float bottomBounce = 0.16f;
    float rimStrength = 0.85f;
    float shadowOffsetY = 8.0f;
    float shadowSpread = 22.0f;
    float shadowOpacity = 1.0f;
    bool useCustomEdge = false;
    ColorArgb customEdge{};
    bool useCustomFocusColor = false;
    ColorArgb customFocusColor{};
    bool inset = false; // 凹陷玻璃槽（如路径显示槽、密码输入槽）
    float hoverT = 0.0f;
    float pressT = 0.0f;
    float focusT = 0.0f;
    float cursorX = -10000.0f;
    float cursorY = -10000.0f;
    bool cursorActive = false;
    float cursorGlowStrength = 0.42f;
    float dpiScale = 1.0f;
};

// 将具有真实边缘光学折射、色散、菲涅尔描边、动态光标追光和双层景深阴影的液态玻璃面板合成至 target。
void CompositeGlassPanel(PixelSurface &target, const PixelSurface &sharpBackdrop,
                         const PixelSurface &blurredBackdrop, const RECT &bounds, const GlassPanelStyle &style,
                         const GlassPalette &pal);

// 在 target 上绘制抗锯齿圆角柔和光条/色块（用于 Hero 左侧状态指示条等）。
void DrawAccentBar(PixelSurface &target, const RECT &bounds, float radius, ColorArgb topColor,
                   ColorArgb bottomColor, ColorArgb glowColor, float glowStrength, float dpiScale);

// 在 target 上绘制水平极细光学分割线。
void DrawOpticalDivider(PixelSurface &target, int x1, int x2, int y, ColorArgb color, float alphaScale = 1.0f);

// 在 target 上绘制抗锯齿圆角高亮条（用于设置行悬停、提权流光条等）。
void DrawSoftHighlightRect(PixelSurface &target, const RECT &bounds, float radius, ColorArgb color,
                           float alphaScale = 1.0f);

// 提权等待流光进度条。
void DrawShimmerProgressBar(PixelSurface &target, const RECT &bounds, float radius, float phase,
                            const GlassPalette &pal, float dpiScale);

enum class GlassButtonKind { Primary, Secondary, DangerHover, Pill, IconOnly };

struct GlassButtonVisual {
    GlassButtonKind kind = GlassButtonKind::Secondary;
    float radius = 13.0f;
    float hoverT = 0.0f;
    float pressT = 0.0f;
    float focusT = 0.0f;
    bool disabled = false;
    bool active = false; // 用于分段切换按钮的选中态
    float cursorX = -10000.0f;
    float cursorY = -10000.0f;
    bool cursorActive = false;
    float dpiScale = 1.0f;
};

enum class VectorIconKind {
    Lock,
    ShieldCheck,
    SparklesUpdate,
    AlertTriangle,
    Folder,
    FolderOpen,
    Copy,
    Check,
    Refresh,
    EyeOpen,
    EyeClosed,
    Sun,
    Moon,
    ThemeAuto,
    CapsLock,
    Info,
    Wrench
};

void DrawVectorIcon(PixelSurface &target, VectorIconKind kind, const RECT &bounds, ColorArgb color,
                    float strokeWidth = 1.75f, float angleDeg = 0.0f);

void DrawGlassButton(PixelSurface &target, const PixelSurface &sharpBackdrop,
                     const PixelSurface &blurredBackdrop, const RECT &bounds, const std::wstring &label,
                     HFONT font, const GlassButtonVisual &vis, const GlassPalette &pal,
                     bool withIcon = false, VectorIconKind icon = VectorIconKind::Refresh,
                     float iconAngleDeg = 0.0f);

void DrawAppleToggle(PixelSurface &target, const RECT &bounds, float knobT, float pressT, float hoverT,
                     float focusT, bool disabled, const GlassPalette &pal, float dpiScale);

void DrawStatusPill(PixelSurface &target, const PixelSurface &sharpBackdrop,
                    const PixelSurface &blurredBackdrop, const RECT &bounds, const std::wstring &text,
                    HFONT font, ColorArgb dotColor, ColorArgb tintColor, bool pulsing, float phase,
                    const GlassPalette &pal, float dpiScale);

void DrawGlassBadgeIcon(PixelSurface &target, const PixelSurface &sharpBackdrop,
                        const PixelSurface &blurredBackdrop, const RECT &bounds, float radius,
                        VectorIconKind icon, ColorArgb accentColor, const GlassPalette &pal, float dpiScale);

void DrawGlassToast(PixelSurface &target, const PixelSurface &sharpBackdrop,
                    const PixelSurface &blurredBackdrop, const RECT &bounds, const std::wstring &text,
                    HFONT font, VectorIconKind icon, ColorArgb iconColor, float alpha,
                    const GlassPalette &pal, float dpiScale);

// 绘制苹果分段控制器内部的悬浮滑动液态玻璃药丸。
void DrawSegmentedGlassThumb(PixelSurface &target, const PixelSurface &sharpBackdrop,
                             const PixelSurface &blurredBackdrop, const RECT &bounds, float hoverT,
                             float pressT, float focusT, const GlassPalette &pal, float dpiScale);

// 在纯图标按钮等锚点上方绘制带边界钳位的微型液态玻璃 Tooltip。
void DrawGlassTooltip(PixelSurface &target, const PixelSurface &sharpBackdrop,
                      const PixelSurface &blurredBackdrop, const RECT &anchor, const std::wstring &text,
                      HFONT font, float alpha, const GlassPalette &pal, float dpiScale);

// 快速逐像素线性混合两张同尺寸画布（用于主题切换交叉淡入）。
void BlendSurfaces(PixelSurface &dst, const PixelSurface &from, const PixelSurface &to, float t);

// 在已 MakeOpaque() 的画布上使用 ClearType GDI 绘制文本，保证字体锐利且 Alpha 为 255。
void DrawClearTypeText(HDC dc, const std::wstring &text, const RECT &bounds, HFONT font, COLORREF color,
                       UINT flags = DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

// 导出 32bpp Top-Down DIBSection 为 BMP 文件（自动确保全不透明 Alpha）。
bool SaveSurfaceBmp(const PixelSurface &surface, const std::wstring &path);

// 指数阻尼插值工具，帧率无关。
float Damp(float current, float target, float lambda, float dt);

// 计算自适应 DPI 圆角文本/徽章宽度辅助。
int MeasureTextWidth(HDC dc, const std::wstring &text, HFONT font);

} // namespace bzap::ui
