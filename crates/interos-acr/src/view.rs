// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Android View System, Hierarchy, Layout Traversal & MotionEvent Engine
//!
//! Provides an in-memory, deterministic implementation of the standard Android View
//! hierarchy, measurement specifications, layout passes, drawing command generation,
//! and touch event dispatch without ambient authority or fake UI coordinates.
//!
//! Implements:
//! - View, ViewGroup, LinearLayout (Horizontal/Vertical), FrameLayout, RelativeLayout, ScrollView
//! - TextView, Button, ImageView, EditText
//! - MeasureSpec (EXACTLY, AT_MOST, UNSPECIFIED)
//! - Measure -> Layout -> Draw traversal
//! - MotionEvent dispatch (ACTION_DOWN, ACTION_MOVE, ACTION_UP) and click listener triggering
//! - Emission of bounded `DrawList` draw operations for compositor scanout

use alloc::string::String;
use alloc::vec::Vec;
use super::draw::{DrawList, DrawOp};

/// Standard Android View visibility modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewVisibility {
    Visible = 0,
    Invisible = 4,
    Gone = 8,
}

/// Layout dimension specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutDimension {
    MatchParent,
    WrapContent,
    Exact(u32),
}

/// Margin or padding offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EdgeOffsets {
    pub left: u32,
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
}

impl EdgeOffsets {
    pub const fn all(val: u32) -> Self {
        Self {
            left: val,
            top: val,
            right: val,
            bottom: val,
        }
    }
}

/// Bounded rectangle representing a View's layout position relative to its parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ViewRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl ViewRect {
    pub fn width(&self) -> u32 {
        (self.right - self.left).max(0) as u32
    }

    pub fn height(&self) -> u32 {
        (self.bottom - self.top).max(0) as u32
    }

    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    pub fn intersects(&self, other: &ViewRect) -> bool {
        self.left < other.right && self.right > other.left && self.top < other.bottom && self.bottom > other.top
    }

    pub fn intersect(&self, other: &ViewRect) -> Option<ViewRect> {
        let left = self.left.max(other.left);
        let top = self.top.max(other.top);
        let right = self.right.min(other.right);
        let bottom = self.bottom.min(other.bottom);
        if left < right && top < bottom {
            Some(ViewRect { left, top, right, bottom })
        } else {
            None
        }
    }

    pub fn union(&self, other: &ViewRect) -> ViewRect {
        ViewRect {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

/// Measurement specification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasureMode {
    Unspecified,
    Exactly,
    AtMost,
}

/// Composite measurement specification encoding mode and pixel size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasureSpec {
    pub size: u32,
    pub mode: MeasureMode,
}

impl MeasureSpec {
    pub const fn make(size: u32, mode: MeasureMode) -> Self {
        Self { size, mode }
    }

    pub const fn exactly(size: u32) -> Self {
        Self {
            size,
            mode: MeasureMode::Exactly,
        }
    }

    pub const fn at_most(size: u32) -> Self {
        Self {
            size,
            mode: MeasureMode::AtMost,
        }
    }

    pub const fn unspecified() -> Self {
        Self {
            size: 0,
            mode: MeasureMode::Unspecified,
        }
    }
}

/// Android MotionEvent action codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MotionAction {
    Down = 0,
    Up = 1,
    Move = 2,
    Cancel = 3,
}

/// A transient message an application asked the platform to display with
/// `Toast.show`, carried by the view that presents the application's surface
/// rather than by the application's view hierarchy.
///
/// WHY it is not a child of the root view: a toast is not laid out in the
/// application's content flow. Adding it as a child would shift every sibling
/// and let the layout pass place it wherever the flow happened to put it,
/// where Android shows it floating over the content. It is therefore held
/// beside the hierarchy and drawn last, over everything else, and it is
/// dropped again by simply rebuilding the presented view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastOverlay {
    pub text: String,
}

/// MotionEvent representing a user touch gesture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionEvent {
    pub action: MotionAction,
    pub x: i32,
    pub y: i32,
    pub timestamp_ms: u64,
}

/// Specific widget types supported by the generic View engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewType {
    Plain,
    TextView {
        text: String,
        text_size: u32,
        text_color: u32,
    },
    Button {
        text: String,
        text_size: u32,
        text_color: u32,
        is_pressed: bool,
    },
    ImageView {
        image_res_id: u32,
        tint_color: Option<u32>,
    },
    EditText {
        hint: String,
        text: String,
    },
    CheckBox {
        text: String,
        checked: bool,
        text_size: u32,
        text_color: u32,
    },
    Switch {
        text: String,
        checked: bool,
        text_size: u32,
        text_color: u32,
    },
    ProgressBar {
        progress: u32,
        max: u32,
    },
    SeekBar {
        progress: u32,
        max: u32,
    },
    ViewGroup {
        kind: ViewGroupKind,
        children: Vec<View>,
    },
}

/// Container layout styles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewGroupKind {
    LinearLayoutVertical,
    LinearLayoutHorizontal,
    FrameLayout,
    RelativeLayout,
    ScrollView,
    ListView,
}

/// Core Android View node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub id: i32,
    pub visibility: ViewVisibility,
    pub layout_width: LayoutDimension,
    pub layout_height: LayoutDimension,
    pub padding: EdgeOffsets,
    pub margins: EdgeOffsets,
    pub measured_width: u32,
    pub measured_height: u32,
    pub bounds: ViewRect,
    pub background_color: Option<u32>,
    pub alpha: u8,
    pub scroll_x: i32,
    pub scroll_y: i32,
    pub is_dirty: bool,
    pub dirty_rect: Option<ViewRect>,
    pub is_clickable: bool,
    pub is_focused: bool,
    pub view_type: ViewType,
    pub on_click_callback: Option<u32>, // Listener or method handle
    pub clicked_count: u32,
    /// Method handle of an application click callback fired by the last
    /// completed click, drained by the owner via `take_pending_click`.
    pub pending_click_callback: Option<u32>,
    pub on_checked_change_callback: Option<u32>,
    pub pending_checked_change: Option<(i32, bool, u32)>,
    pub on_seek_change_callback: Option<u32>,
    pub pending_seek_change: Option<(i32, u32, u32)>,
    pub on_item_click_callback: Option<u32>,
    pub pending_item_click: Option<(i32, usize, u32)>,
    /// Message the application asked the platform to show (`Toast.show`).
    /// `None` means nothing is on screen; this is presentation state, so it
    /// takes no part in measure or layout.
    pub toast_overlay: Option<ToastOverlay>,
    /// The VM object id this render node was built from, or `0` when the node
    /// was not built from the VM (hand-assembled test trees). The touch
    /// dispatcher uses it to resolve an application `onTouchEvent` override
    /// on the node that consumed the touch: `0` means no override is
    /// resolvable and the native touch handling stands.
    pub vm_object_id: u32,
    /// The view the application's own `onTouchEvent` ran on for the last
    /// delivered event, and the event's handle: `(vm_object_id, handle)`.
    /// Drained by the owner via `take_pending_touch_target` exactly once
    /// per delivered event, following the same one-shot pattern as
    /// [`View::take_pending_click`].
    pub pending_touch_target: Option<(u32, u32)>,
}

#[inline(always)]
fn apply_view_alpha(color: u32, view_alpha: u8) -> u32 {
    if view_alpha == 255 {
        return color;
    }
    let orig_alpha = (color >> 24) & 0xFF;
    let new_alpha = (orig_alpha * (view_alpha as u32) + 127) / 255;
    (new_alpha << 24) | (color & 0x00FF_FFFF)
}

impl View {
    pub fn new(id: i32, view_type: ViewType) -> Self {
        let is_clickable = matches!(
            view_type,
            ViewType::Button { .. }
                | ViewType::CheckBox { .. }
                | ViewType::Switch { .. }
                | ViewType::SeekBar { .. }
                | ViewType::EditText { .. }
        );
        Self {
            id,
            visibility: ViewVisibility::Visible,
            layout_width: LayoutDimension::WrapContent,
            layout_height: LayoutDimension::WrapContent,
            padding: EdgeOffsets::default(),
            margins: EdgeOffsets::default(),
            measured_width: 0,
            measured_height: 0,
            bounds: ViewRect::default(),
            background_color: None,
            alpha: 255,
            scroll_x: 0,
            scroll_y: 0,
            is_dirty: true,
            dirty_rect: None,
            is_clickable,
            is_focused: false,
            view_type,
            on_click_callback: None,
            clicked_count: 0,
            pending_click_callback: None,
            on_checked_change_callback: None,
            pending_checked_change: None,
            on_seek_change_callback: None,
            pending_seek_change: None,
            on_item_click_callback: None,
            pending_item_click: None,
            toast_overlay: None,
            vm_object_id: 0,
            pending_touch_target: None,
        }
    }

    /// Attaches a toast overlay to this view, replacing any toast already
    /// showing: a new `Toast.show` takes the place of the previous one, as it
    /// does on a device, where only one toast is on screen at a time.
    pub fn show_toast_overlay(&mut self, text: &str) {
        self.toast_overlay = Some(ToastOverlay {
            text: String::from(text),
        });
    }

    /// Draws the toast overlay over this view's own bounds.
    ///
    /// WHY it is drawn here and not by the caller: the overlay belongs to the
    /// view that presents the application's surface, so only that view carries
    /// it, and it must land after every child is drawn or the application's
    /// own content would cover it.
    fn draw_toast_overlay(&self, draw_list: &mut DrawList) {
        let Some(toast) = self.toast_overlay.as_ref() else {
            return;
        };
        if toast.text.is_empty() {
            return;
        }
        let w = self.bounds.width();
        let h = self.bounds.height();
        if w == 0 || h == 0 {
            return;
        }
        // A plate two thirds of the way across and 48px tall, centred, near
        // the bottom of the presenting surface -- where a device puts it.
        let toast_w = (((w as u64) * 2 / 3).max(64).min(w as u64)) as u32;
        let toast_h = 48u32.min(h);
        let toast_x = self.bounds.left + ((w - toast_w) / 2) as i32;
        let toast_y = self.bounds.bottom - toast_h as i32;
        let _ = draw_list.push(DrawOp::FillRect {
            x: toast_x,
            y: toast_y,
            width: toast_w,
            height: toast_h,
            color: 0xFF303030,
        });
        let _ = draw_list.push(DrawOp::DrawText {
            x: toast_x + 12,
            y: toast_y + ((toast_h as i32) - 14) / 2,
            text: toast.text.clone(),
            color: 0xFFFFFFFF,
            size: 14,
        });
    }

    /// Installs the application-defined click callback (a DEX method handle).
    pub fn set_on_click_callback(&mut self, method_handle: u32) {
        self.on_click_callback = Some(method_handle);
    }

    /// Depth-first drain of the first pending click callback recorded by this
    /// subtree, clearing it so each click is delivered exactly once.
    pub fn take_pending_click(&mut self) -> Option<u32> {
        if let Some(cb) = self.pending_click_callback.take() {
            return Some(cb);
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                if let Some(cb) = child.take_pending_click() {
                    return Some(cb);
                }
            }
        }
        None
    }

    pub fn take_pending_checked_change(&mut self) -> Option<(i32, bool, u32)> {
        if let Some(ev) = self.pending_checked_change.take() {
            return Some(ev);
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                if let Some(ev) = child.take_pending_checked_change() {
                    return Some(ev);
                }
            }
        }
        None
    }

    pub fn take_pending_seek_change(&mut self) -> Option<(i32, u32, u32)> {
        if let Some(ev) = self.pending_seek_change.take() {
            return Some(ev);
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                if let Some(ev) = child.take_pending_seek_change() {
                    return Some(ev);
                }
            }
        }
        None
    }

    pub fn take_pending_item_click(&mut self) -> Option<(i32, usize, u32)> {
        if let Some(ev) = self.pending_item_click.take() {
            return Some(ev);
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                if let Some(ev) = child.take_pending_item_click() {
                    return Some(ev);
                }
            }
        }
        None
    }

    /// Depth-first drain of the touch target the application's own
    /// `onTouchEvent` last ran on, clearing it so each delivered event
    /// hands the runtime exactly one execution.
    pub fn take_pending_touch_target(&mut self) -> Option<(u32, u32)> {
        if let Some(t) = self.pending_touch_target.take() {
            return Some(t);
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                if let Some(t) = child.take_pending_touch_target() {
                    return Some(t);
                }
            }
        }
        None
    }

    pub fn text_view(id: i32, text: &str, text_size: u32, text_color: u32) -> Self {
        Self::new(
            id,
            ViewType::TextView {
                text: String::from(text),
                text_size,
                text_color,
            },
        )
    }

    pub fn button(id: i32, text: &str, text_size: u32, text_color: u32) -> Self {
        let mut btn = Self::new(
            id,
            ViewType::Button {
                text: String::from(text),
                text_size,
                text_color,
                is_pressed: false,
            },
        );
        btn.is_clickable = true;
        btn.padding = EdgeOffsets::all(8);
        btn.background_color = Some(0xFF333333);
        btn
    }

    pub fn check_box(id: i32, text: &str, checked: bool, text_size: u32, text_color: u32) -> Self {
        Self::new(
            id,
            ViewType::CheckBox {
                text: String::from(text),
                checked,
                text_size,
                text_color,
            },
        )
    }

    pub fn switch(id: i32, text: &str, checked: bool, text_size: u32, text_color: u32) -> Self {
        Self::new(
            id,
            ViewType::Switch {
                text: String::from(text),
                checked,
                text_size,
                text_color,
            },
        )
    }

    pub fn progress_bar(id: i32, progress: u32, max: u32) -> Self {
        Self::new(
            id,
            ViewType::ProgressBar {
                progress,
                max: max.max(1),
            },
        )
    }

    pub fn seek_bar(id: i32, progress: u32, max: u32) -> Self {
        Self::new(
            id,
            ViewType::SeekBar {
                progress,
                max: max.max(1),
            },
        )
    }

    pub fn linear_layout(id: i32, vertical: bool) -> Self {
        let kind = if vertical {
            ViewGroupKind::LinearLayoutVertical
        } else {
            ViewGroupKind::LinearLayoutHorizontal
        };
        Self::new(id, ViewType::ViewGroup { kind, children: Vec::new() })
    }

    pub fn list_view(id: i32) -> Self {
        Self::new(
            id,
            ViewType::ViewGroup {
                kind: ViewGroupKind::ListView,
                children: Vec::new(),
            },
        )
    }

    pub fn add_child(&mut self, child: View) {
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            children.push(child);
        }
    }

    /// Marks the view as dirty and records its bounds as needing redrawing.
    pub fn invalidate(&mut self) {
        self.is_dirty = true;
        self.dirty_rect = Some(self.bounds);
    }

    /// Measures the view and all its children given parent MeasureSpecs.
    pub fn measure(&mut self, width_spec: MeasureSpec, height_spec: MeasureSpec) {
        if self.visibility == ViewVisibility::Gone {
            self.measured_width = 0;
            self.measured_height = 0;
            return;
        }

        match &mut self.view_type {
            ViewType::Plain => {
                let w = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(100),
                    MeasureMode::Unspecified => 100,
                };
                let h = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(100),
                    MeasureMode::Unspecified => 100,
                };
                self.measured_width = w;
                self.measured_height = h;
            }
            ViewType::TextView { text, text_size, .. } | ViewType::Button { text, text_size, .. } => {
                let char_width = (*text_size).max(8) * 6 / 10;
                let text_w = (text.len() as u32) * char_width + self.padding.left + self.padding.right;
                let text_h = *text_size + self.padding.top + self.padding.bottom;

                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(text_w),
                    MeasureMode::Unspecified => text_w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(text_h),
                    MeasureMode::Unspecified => text_h,
                };
            }
            ViewType::ImageView { .. } => {
                let def_w = 48 + self.padding.left + self.padding.right;
                let def_h = 48 + self.padding.top + self.padding.bottom;
                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(def_w),
                    MeasureMode::Unspecified => def_w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(def_h),
                    MeasureMode::Unspecified => def_h,
                };
            }
            ViewType::EditText { hint, text, .. } => {
                let len = text.len().max(hint.len()) as u32;
                let w = len * 10 + self.padding.left + self.padding.right + 20;
                let h = 40 + self.padding.top + self.padding.bottom;
                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(w),
                    MeasureMode::Unspecified => w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(h),
                    MeasureMode::Unspecified => h,
                };
            }
            ViewType::CheckBox { text, text_size, .. } => {
                let char_width = (*text_size).max(8) * 6 / 10;
                let w = 20 + 8 + (text.len() as u32) * char_width + self.padding.left + self.padding.right;
                let h = (*text_size).max(24) + self.padding.top + self.padding.bottom;
                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(w),
                    MeasureMode::Unspecified => w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(h),
                    MeasureMode::Unspecified => h,
                };
            }
            ViewType::Switch { text, text_size, .. } => {
                let char_width = (*text_size).max(8) * 6 / 10;
                let w = 36 + 8 + (text.len() as u32) * char_width + self.padding.left + self.padding.right;
                let h = (*text_size).max(24) + self.padding.top + self.padding.bottom;
                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(w),
                    MeasureMode::Unspecified => w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(h),
                    MeasureMode::Unspecified => h,
                };
            }
            ViewType::ProgressBar { .. } => {
                let def_w = 160 + self.padding.left + self.padding.right;
                let def_h = 12 + self.padding.top + self.padding.bottom;
                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(def_w),
                    MeasureMode::Unspecified => def_w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(def_h),
                    MeasureMode::Unspecified => def_h,
                };
            }
            ViewType::SeekBar { .. } => {
                let def_w = 160 + self.padding.left + self.padding.right;
                let def_h = 24 + self.padding.top + self.padding.bottom;
                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(def_w),
                    MeasureMode::Unspecified => def_w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(def_h),
                    MeasureMode::Unspecified => def_h,
                };
            }
            ViewType::ViewGroup { kind, children } => {
                let mut total_w = self.padding.left + self.padding.right;
                let mut total_h = self.padding.top + self.padding.bottom;
                let mut max_child_w = 0u32;
                let mut max_child_h = 0u32;

                let child_w_spec = match width_spec.mode {
                    MeasureMode::Exactly => MeasureSpec::at_most(width_spec.size.saturating_sub(total_w)),
                    MeasureMode::AtMost => MeasureSpec::at_most(width_spec.size.saturating_sub(total_w)),
                    MeasureMode::Unspecified => MeasureSpec::unspecified(),
                };
                let child_h_spec = match kind {
                    ViewGroupKind::ScrollView | ViewGroupKind::ListView => MeasureSpec::unspecified(),
                    _ => match height_spec.mode {
                        MeasureMode::Exactly => MeasureSpec::at_most(height_spec.size.saturating_sub(total_h)),
                        MeasureMode::AtMost => MeasureSpec::at_most(height_spec.size.saturating_sub(total_h)),
                        MeasureMode::Unspecified => MeasureSpec::unspecified(),
                    },
                };

                for child in children.iter_mut() {
                    let cw_spec = match child.layout_width {
                        LayoutDimension::Exact(px) => MeasureSpec::make(px, MeasureMode::Exactly),
                        _ => child_w_spec,
                    };
                    let ch_spec = match child.layout_height {
                        LayoutDimension::Exact(px) => MeasureSpec::make(px, MeasureMode::Exactly),
                        _ => child_h_spec,
                    };
                    child.measure(cw_spec, ch_spec);
                    let cw = child.measured_width + child.margins.left + child.margins.right;
                    let ch = child.measured_height + child.margins.top + child.margins.bottom;

                    match kind {
                        ViewGroupKind::LinearLayoutVertical | ViewGroupKind::ListView => {
                            total_h += ch;
                            max_child_w = max_child_w.max(cw);
                        }
                        ViewGroupKind::LinearLayoutHorizontal => {
                            total_w += cw;
                            max_child_h = max_child_h.max(ch);
                        }
                        ViewGroupKind::FrameLayout | ViewGroupKind::RelativeLayout | ViewGroupKind::ScrollView => {
                            max_child_w = max_child_w.max(cw);
                            max_child_h = max_child_h.max(ch);
                        }
                    }
                }

                let desired_w = match kind {
                    ViewGroupKind::LinearLayoutVertical
                    | ViewGroupKind::FrameLayout
                    | ViewGroupKind::RelativeLayout
                    | ViewGroupKind::ScrollView
                    | ViewGroupKind::ListView => max_child_w + self.padding.left + self.padding.right,
                    ViewGroupKind::LinearLayoutHorizontal => total_w,
                };

                let desired_h = match kind {
                    ViewGroupKind::LinearLayoutVertical | ViewGroupKind::ListView => total_h,
                    ViewGroupKind::LinearLayoutHorizontal
                    | ViewGroupKind::FrameLayout
                    | ViewGroupKind::RelativeLayout
                    | ViewGroupKind::ScrollView => max_child_h + self.padding.top + self.padding.bottom,
                };

                self.measured_width = match width_spec.mode {
                    MeasureMode::Exactly => width_spec.size,
                    MeasureMode::AtMost => width_spec.size.min(desired_w),
                    MeasureMode::Unspecified => desired_w,
                };
                self.measured_height = match height_spec.mode {
                    MeasureMode::Exactly => height_spec.size,
                    MeasureMode::AtMost => height_spec.size.min(desired_h),
                    MeasureMode::Unspecified => desired_h,
                };
            }
        }
    }

    /// Positions the view and its children within the specified layout coordinates.
    pub fn layout(&mut self, left: i32, top: i32, right: i32, bottom: i32) {
        self.bounds = ViewRect { left, top, right, bottom };

        if let ViewType::ViewGroup { kind, children } = &mut self.view_type {
            let inner_left = left + (self.padding.left as i32);
            let inner_top = top + (self.padding.top as i32);
            let inner_right = right - (self.padding.right as i32);
            let inner_bottom = bottom - (self.padding.bottom as i32);

            let mut cur_y = inner_top;
            let mut cur_x = inner_left;

            for child in children.iter_mut() {
                if child.visibility == ViewVisibility::Gone {
                    continue;
                }

                let cw = child.measured_width as i32;
                let ch = child.measured_height as i32;
                let cl = cur_x + (child.margins.left as i32);
                let ct = cur_y + (child.margins.top as i32);

                match kind {
                    ViewGroupKind::LinearLayoutVertical => {
                        let cr = (cl + cw).min(inner_right);
                        let cb = ct + ch;
                        child.layout(cl, ct, cr, cb);
                        cur_y = cb + (child.margins.bottom as i32);
                    }
                    ViewGroupKind::LinearLayoutHorizontal => {
                        let cr = cl + cw;
                        let cb = (ct + ch).min(inner_bottom);
                        child.layout(cl, ct, cr, cb);
                        cur_x = cr + (child.margins.right as i32);
                    }
                    ViewGroupKind::FrameLayout | ViewGroupKind::RelativeLayout => {
                        let cr = (cl + cw).min(inner_right);
                        let cb = (ct + ch).min(inner_bottom);
                        child.layout(cl, ct, cr, cb);
                    }
                    ViewGroupKind::ScrollView => {
                        // WHY cur_y advances exactly as the ListView arm
                        // does: a ScrollView stacks its children down the
                        // content column, so each child starts below the one
                        // before it. The old arm left cur_y untouched, so
                        // every child was placed at the same inner_top and
                        // children after the first were drawn on top of it --
                        // invisible, and unreachable by scrolling because
                        // max_scroll_y measured only the tallest child.
                        let child_top = ct - self.scroll_y;
                        let cr = (cl + cw).min(inner_right);
                        let cb = child_top + ch;
                        child.layout(cl, child_top, cr, cb);
                        cur_y = ct + ch + (child.margins.bottom as i32);
                    }
                    ViewGroupKind::ListView => {
                        let child_top = ct - self.scroll_y;
                        let cr = (cl + cw).min(inner_right);
                        let cb = child_top + ch;
                        child.layout(cl, child_top, cr, cb);
                        cur_y = ct + ch + (child.margins.bottom as i32);
                    }
                }
            }
        }
    }

    /// Traverses the view hierarchy and generates draw commands into the target DrawList.
    pub fn draw(&self, draw_list: &mut DrawList) {
        if self.visibility != ViewVisibility::Visible || self.alpha == 0 {
            return;
        }

        let w = self.bounds.width();
        let h = self.bounds.height();
        if w == 0 || h == 0 {
            return;
        }

        // Clip ScrollView/ListView children to inner bounds
        if let ViewType::ViewGroup { kind: ViewGroupKind::ScrollView | ViewGroupKind::ListView, children } = &self.view_type {
            let inner_w = w.saturating_sub(self.padding.left + self.padding.right);
            let inner_h = h.saturating_sub(self.padding.top + self.padding.bottom);
            let _ = draw_list.push(DrawOp::PushClip {
                x: self.bounds.left + self.padding.left as i32,
                y: self.bounds.top + self.padding.top as i32,
                width: inner_w,
                height: inner_h,
            });
            for child in children {
                child.draw(draw_list);
            }
            let _ = draw_list.push(DrawOp::PopClip);
            // Outside the clip: a toast drawn while this container is clipped
            // would be cut off by this container's own bounds.
            self.draw_toast_overlay(draw_list);
            return;
        }

        // 1. Draw Background
        if let Some(bg_color) = self.background_color {
            let effective_color = apply_view_alpha(bg_color, self.alpha);
            let _ = draw_list.push(DrawOp::FillRect {
                x: self.bounds.left,
                y: self.bounds.top,
                width: w,
                height: h,
                color: effective_color,
            });
        }

        // 2. Draw Self Specifics
        match &self.view_type {
            ViewType::Button { text, text_color, is_pressed, text_size } => {
                let border_color = if *is_pressed { 0xFF666666 } else { *text_color };
                if self.clicked_count > 0 {
                    let _ = draw_list.push(DrawOp::FillRect {
                        x: self.bounds.left + 1,
                        y: self.bounds.top + 1,
                        width: w.saturating_sub(2),
                        height: h.saturating_sub(2),
                        color: 0xFF1B5E20,
                    });
                }
                // Draw 1-px button border
                let _ = draw_list.push(DrawOp::DrawHLine {
                    x: self.bounds.left,
                    y: self.bounds.top,
                    width: w,
                    color: border_color,
                });
                let _ = draw_list.push(DrawOp::DrawHLine {
                    x: self.bounds.left,
                    y: self.bounds.bottom.saturating_sub(1),
                    width: w,
                    color: border_color,
                });
                let _ = draw_list.push(DrawOp::DrawVLine {
                    x: self.bounds.left,
                    y: self.bounds.top,
                    height: h,
                    color: border_color,
                });
                let _ = draw_list.push(DrawOp::DrawVLine {
                    x: self.bounds.right.saturating_sub(1),
                    y: self.bounds.top,
                    height: h,
                    color: border_color,
                });
                // Render the real button text. Click state is shown by the
                // activated background, never by a fabricated "[Clicked: N]" label.
                let display_text = text.clone();
                let _ = draw_list.push(DrawOp::DrawText {
                    x: self.bounds.left + 8,
                    y: self.bounds.top + 8,
                    text: display_text,
                    color: *text_color,
                    size: *text_size,
                });
            }
            ViewType::TextView { text, text_color, text_size } => {
                // Render baseline underline accent for text bounding
                let _ = draw_list.push(DrawOp::DrawHLine {
                    x: self.bounds.left,
                    y: self.bounds.bottom.saturating_sub(2),
                    width: w.min(32),
                    color: *text_color,
                });
                // Render actual text glyphs using sovereign typography stack!
                let _ = draw_list.push(DrawOp::DrawText {
                    x: self.bounds.left + 4,
                    y: self.bounds.top + 4,
                    text: text.clone(),
                    color: *text_color,
                    size: *text_size,
                });
            }
            ViewType::EditText { text, hint } => {
                let display_text = if text.is_empty() { hint.as_str() } else { text.as_str() };
                let color = if text.is_empty() { 0xFF888888 } else { 0xFFFFFFFF };
                let _ = draw_list.push(DrawOp::DrawText {
                    x: self.bounds.left + 4,
                    y: self.bounds.top + 4,
                    text: String::from(display_text),
                    color,
                    size: 14,
                });
                // Render cursor when focused
                if self.is_focused {
                    let cursor_x = self.bounds.left + 4 + (text.len() as i32 * 9);
                    let _ = draw_list.push(DrawOp::DrawVLine {
                        x: cursor_x,
                        y: self.bounds.top + 4,
                        height: 16,
                        color: 0xFFFFFFFF,
                    });
                }
            }
            ViewType::ImageView { image_res_id, .. } => {
                let _ = draw_list.push(DrawOp::FillRect {
                    x: self.bounds.left,
                    y: self.bounds.top,
                    width: w,
                    height: h,
                    color: 0xFF2A2A2A,
                });
                let res_label = alloc::format!("IMG:{:x}", image_res_id);
                let _ = draw_list.push(DrawOp::DrawText {
                    x: self.bounds.left + 4,
                    y: self.bounds.top + 4,
                    text: res_label,
                    color: 0xFFAAAAAA,
                    size: 12,
                });
            }
            ViewType::CheckBox { text, checked, text_color, text_size } => {
                let box_x = self.bounds.left + 2;
                let box_y = self.bounds.top + (h as i32 - 16).max(0) / 2;
                let _ = draw_list.push(DrawOp::FillRect {
                    x: box_x,
                    y: box_y,
                    width: 16,
                    height: 16,
                    color: if *checked { 0xFF2E7D32 } else { 0xFF444444 },
                });
                if !text.is_empty() {
                    let _ = draw_list.push(DrawOp::DrawText {
                        x: box_x + 22,
                        y: self.bounds.top + 4,
                        text: text.clone(),
                        color: *text_color,
                        size: *text_size,
                    });
                }
            }
            ViewType::Switch { text, checked, text_color, text_size } => {
                let track_x = self.bounds.left + 2;
                let track_y = self.bounds.top + (h as i32 - 16).max(0) / 2;
                let _ = draw_list.push(DrawOp::FillRect {
                    x: track_x,
                    y: track_y,
                    width: 32,
                    height: 16,
                    color: if *checked { 0xFF2E7D32 } else { 0xFF555555 },
                });
                let thumb_x = if *checked { track_x + 18 } else { track_x + 2 };
                let _ = draw_list.push(DrawOp::FillRect {
                    x: thumb_x,
                    y: track_y + 2,
                    width: 12,
                    height: 12,
                    color: 0xFFFFFFFF,
                });
                if !text.is_empty() {
                    let _ = draw_list.push(DrawOp::DrawText {
                        x: track_x + 38,
                        y: self.bounds.top + 4,
                        text: text.clone(),
                        color: *text_color,
                        size: *text_size,
                    });
                }
            }
            ViewType::ProgressBar { progress, max } => {
                let _ = draw_list.push(DrawOp::FillRect {
                    x: self.bounds.left,
                    y: self.bounds.top,
                    width: w,
                    height: h,
                    color: 0xFF333333,
                });
                let denom = (*max).max(1);
                let clamped = (*progress).min(denom);
                let fill_w = (w as u64 * clamped as u64 / denom as u64) as u32;
                if fill_w > 0 {
                    let _ = draw_list.push(DrawOp::FillRect {
                        x: self.bounds.left,
                        y: self.bounds.top,
                        width: fill_w,
                        height: h,
                        color: 0xFF4CAF50,
                    });
                }
            }
            ViewType::SeekBar { progress, max } => {
                let track_y = self.bounds.top + (h as i32 - 6).max(0) / 2;
                let _ = draw_list.push(DrawOp::FillRect {
                    x: self.bounds.left,
                    y: track_y,
                    width: w,
                    height: 6,
                    color: 0xFF333333,
                });
                let denom = (*max).max(1);
                let clamped = (*progress).min(denom);
                let fill_w = (w as u64 * clamped as u64 / denom as u64) as u32;
                if fill_w > 0 {
                    let _ = draw_list.push(DrawOp::FillRect {
                        x: self.bounds.left,
                        y: track_y,
                        width: fill_w,
                        height: 6,
                        color: 0xFF4CAF50,
                    });
                }
                let thumb_x = (self.bounds.left + fill_w as i32 - 6).clamp(self.bounds.left, self.bounds.right.saturating_sub(12));
                let thumb_y = self.bounds.top + (h as i32 - 12).max(0) / 2;
                let _ = draw_list.push(DrawOp::FillRect {
                    x: thumb_x,
                    y: thumb_y,
                    width: 12,
                    height: 12,
                    color: 0xFFFFFFFF,
                });
            }
            _ => {}
        }

        // 3. Draw Children
        if let ViewType::ViewGroup { children, .. } = &self.view_type {
            for child in children {
                child.draw(draw_list);
            }
        }

        // 4. Draw the toast overlay last, over this view's own content.
        self.draw_toast_overlay(draw_list);
    }

    /// Records that this view consumed the current touch, when the view is backed
    /// by a VM object the application's own `onTouchEvent` can be resolved for.
    ///
    /// WHY the handle is zero: the manager owns the delivered event object and
    /// passes it as the event argument; the tuple's second element is a reserved
    /// per-event handle that this delivery does not need. Recording it keeps the
    /// target's shape stable for the manager's drain and for future per-event
    /// tokens without pretending a handle exists.
    fn note_touch_target(&mut self) {
        if self.vm_object_id != 0 {
            self.pending_touch_target = Some((self.vm_object_id, 0));
        }
    }

    /// Dispatches a touch MotionEvent down the view hierarchy.
    ///
    /// WHY the target is recorded here: the manager hands the consumed view's
    /// own `onTouchEvent` the delivered event. The target is recorded on the
    /// view that consumed the event (not on the root) so the manager's
    /// depth-first drain finds exactly the view that handled the touch, and a
    /// stale target from a previous event cannot survive the dispatch. Views
    /// assembled without a VM object id have no resolvable override and record
    /// nothing; the native handling stands.
    pub fn dispatch_touch_event(&mut self, event: &MotionEvent) -> bool {
        self.pending_touch_target = None;
        if self.visibility != ViewVisibility::Visible {
            return false;
        }

        if !self.bounds.contains(event.x, event.y) {
            if let ViewType::Button { is_pressed, .. } = &mut self.view_type {
                *is_pressed = false;
            }
            return false;
        }

        // 1. Give children first opportunity (reverse z-order)
        let is_list_view = matches!(
            self.view_type,
            ViewType::ViewGroup {
                kind: ViewGroupKind::ListView,
                ..
            }
        );
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            let mut hit_idx = None;
            for (idx, child) in children.iter_mut().enumerate().rev() {
                if is_list_view && child.bounds.contains(event.x, event.y) {
                    child.dispatch_touch_event(event);
                    hit_idx = Some(idx);
                    break;
                } else if child.dispatch_touch_event(event) {
                    hit_idx = Some(idx);
                    break;
                }
            }
            if let Some(winner) = hit_idx {
                if event.action == MotionAction::Up {
                    self.is_focused = false;
                    for (idx, child) in children.iter_mut().enumerate() {
                        if idx != winner {
                            child.clear_focus();
                        }
                    }
                    if is_list_view {
                        if let Some(cb) = self.on_item_click_callback {
                            self.pending_item_click = Some((self.id, winner, cb));
                        }
                    }
                }
                return true;
            }
        }

        // 2. Handle self touch
        if self.is_clickable {
            match event.action {
                MotionAction::Down => {
                    match &mut self.view_type {
                        ViewType::Button { is_pressed, .. } => *is_pressed = true,
                        ViewType::SeekBar { progress, max } => {
                            let w = self.bounds.width().max(1);
                            let rel = (event.x - self.bounds.left).clamp(0, w as i32) as u64;
                            *progress = (rel * (*max).max(1) as u64 / w as u64) as u32;
                        }
                        _ => {}
                    }
                    self.note_touch_target();
                    return true;
                }
                MotionAction::Move => {
                    if let ViewType::SeekBar { progress, max } = &mut self.view_type {
                        let w = self.bounds.width().max(1);
                        let rel = (event.x - self.bounds.left).clamp(0, w as i32) as u64;
                        *progress = (rel * (*max).max(1) as u64 / w as u64) as u32;
                        if let Some(cb) = self.on_seek_change_callback {
                            self.pending_seek_change = Some((self.id, *progress, cb));
                        }
                    }
                    self.note_touch_target();
                    return true;
                }
                MotionAction::Up => {
                    match &mut self.view_type {
                        ViewType::Button { is_pressed, .. } => *is_pressed = false,
                        ViewType::CheckBox { checked, .. } | ViewType::Switch { checked, .. } => {
                            *checked = !*checked;
                            if let Some(cb) = self.on_checked_change_callback {
                                self.pending_checked_change = Some((self.id, *checked, cb));
                            }
                        }
                        ViewType::SeekBar { progress, max } => {
                            let w = self.bounds.width().max(1);
                            let rel = (event.x - self.bounds.left).clamp(0, w as i32) as u64;
                            *progress = (rel * (*max).max(1) as u64 / w as u64) as u32;
                            if let Some(cb) = self.on_seek_change_callback {
                                self.pending_seek_change = Some((self.id, *progress, cb));
                            }
                        }
                        _ => {}
                    }
                    self.is_focused = true;
                    self.clicked_count += 1;
                    // Record the application-defined callback (method handle) for
                    // the owner to execute; no label is fabricated here.
                    if let Some(cb) = self.on_click_callback {
                        self.pending_click_callback = Some(cb);
                    }
                    self.note_touch_target();
                    return true;
                }
                MotionAction::Cancel => {
                    if let ViewType::Button { is_pressed, .. } = &mut self.view_type {
                        *is_pressed = false;
                    }
                    self.note_touch_target();
                    return true;
                }
            }
        }

        false
    }

    /// Clears focus recursively across this view and all descendants.
    pub fn clear_focus(&mut self) {
        self.is_focused = false;
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                child.clear_focus();
            }
        }
    }

    /// Returns `(view_id, text)` of the currently focused `EditText`, if any.
    pub fn focused_edit_text(&self) -> Option<(i32, &str)> {
        if let ViewType::EditText { text, .. } = &self.view_type {
            if self.is_focused {
                return Some((self.id, text.as_str()));
            }
        }
        if let ViewType::ViewGroup { children, .. } = &self.view_type {
            for child in children {
                if let Some(found) = child.focused_edit_text() {
                    return Some(found);
                }
            }
        }
        None
    }

    /// Maximum vertical scroll offset for `ScrollView` containers.
    pub fn max_scroll_y(&self) -> i32 {
        let ViewType::ViewGroup { kind: ViewGroupKind::ScrollView | ViewGroupKind::ListView, children } = &self.view_type else {
            return 0;
        };
        let viewport_h = self.bounds.height()
            .saturating_sub(self.padding.top + self.padding.bottom) as i32;
        // WHY the children are summed instead of reduced to the tallest: the
        // layout arm above stacks every child below the previous one, so the
        // column a ScrollView scrolls over is the sum of their heights plus
        // their margins, not the height of the tallest one. Taking the
        // maximum under-reported the range, and the bottom of the content
        // could not be scrolled to. Padding is counted on both sides because
        // it is part of the content and the viewport is measured with the
        // same padding already removed.
        let mut content_h: i32 = (self.padding.top + self.padding.bottom) as i32;
        for child in children.iter() {
            if child.visibility == ViewVisibility::Gone {
                continue;
            }
            content_h = content_h.saturating_add(child.measured_height as i32);
            content_h = content_h.saturating_add((child.margins.top + child.margins.bottom) as i32);
        }
        content_h.saturating_sub(viewport_h).max(0)
    }

    /// Dispatches a vertical scroll delta `(dy)` at `(x, y)` to the deepest `ScrollView`.
    pub fn dispatch_scroll(&mut self, x: i32, y: i32, dy: i32) -> bool {
        if self.visibility != ViewVisibility::Visible || !self.bounds.contains(x, y) {
            return false;
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut().rev() {
                if child.dispatch_scroll(x, y, dy) {
                    return true;
                }
            }
        }
        if matches!(self.view_type, ViewType::ViewGroup { kind: ViewGroupKind::ScrollView | ViewGroupKind::ListView, .. }) {
            let max_y = self.max_scroll_y();
            self.scroll_y = (self.scroll_y.saturating_add(dy)).clamp(0, max_y);
            self.layout(self.bounds.left, self.bounds.top, self.bounds.right, self.bounds.bottom);
            self.is_dirty = true;
            return true;
        }
        false
    }

    /// Dispatches a character key event to the focused `EditText` in the hierarchy.
    pub fn dispatch_key_event(&mut self, ch: char) -> bool {
        if self.visibility != ViewVisibility::Visible {
            return false;
        }
        if let ViewType::ViewGroup { children, .. } = &mut self.view_type {
            for child in children.iter_mut() {
                if child.dispatch_key_event(ch) {
                    return true;
                }
            }
        }
        if let ViewType::EditText { text, .. } = &mut self.view_type {
            if self.is_focused {
                if ch == '\x08' || ch == '\x7f' {
                    text.pop();
                    self.is_dirty = true;
                    return true;
                }
                if !ch.is_control() && text.len() < 4096 {
                    text.push(ch);
                    self.is_dirty = true;
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_view_measure_layout_and_touch() {
        let mut root = View::linear_layout(1, true);
        root.layout_width = LayoutDimension::MatchParent;
        root.layout_height = LayoutDimension::MatchParent;

        let tv = View::text_view(2, "InterOS Title", 16, 0xFFFFFFFF);
        let mut btn = View::button(3, "Submit", 14, 0xFF00FF00);
        btn.layout_width = LayoutDimension::Exact(200);
        btn.layout_height = LayoutDimension::Exact(50);

        root.add_child(tv);
        root.add_child(btn);

        root.measure(
            MeasureSpec::make(720, MeasureMode::Exactly),
            MeasureSpec::make(1440, MeasureMode::Exactly),
        );
        assert_eq!(root.measured_width, 720);
        assert_eq!(root.measured_height, 1440);

        root.layout(0, 0, 720, 1440);
        assert_eq!(root.bounds.width(), 720);
        assert_eq!(root.bounds.height(), 1440);

        let mut dl = DrawList::new();
        root.draw(&mut dl);
        assert!(!dl.ops().is_empty());

        let btn_bounds = if let ViewType::ViewGroup { children, .. } = &root.view_type {
            children[1].bounds
        } else {
            panic!("expected viewgroup");
        };

        let touch_down = MotionEvent {
            action: MotionAction::Down,
            x: btn_bounds.left + 10,
            y: btn_bounds.top + 10,
            timestamp_ms: 100,
        };
        assert!(root.dispatch_touch_event(&touch_down));

        let touch_up = MotionEvent {
            action: MotionAction::Up,
            x: btn_bounds.left + 10,
            y: btn_bounds.top + 10,
            timestamp_ms: 150,
        };
        assert!(root.dispatch_touch_event(&touch_up));

        if let ViewType::ViewGroup { children, .. } = &root.view_type {
            assert_eq!(children[1].clicked_count, 1);
        }

        let mut dl_after = DrawList::new();
        root.draw(&mut dl_after);
        // A completed click must NOT synthesize a "[Clicked: N]" label; the real
        // button text is rendered and the app callback is dispatched by the owner.
        let has_fabricated_label = dl_after.ops().iter().any(|op| {
            if let DrawOp::DrawText { text, .. } = op {
                text.contains("[Clicked:")
            } else {
                false
            }
        });
        assert!(!has_fabricated_label, "no hardcoded [Clicked:N] label may be rendered");
        let has_activated_bg = dl_after.ops().iter().any(|op| {
            if let DrawOp::FillRect { color, .. } = op {
                *color == 0xFF1B5E20
            } else {
                false
            }
        });
        assert!(has_activated_bg, "UI state must reflect touch mutation in button background");
    }

    #[test]
    fn test_view_rect_and_visibility() {
        let rect = ViewRect { left: 10, top: 20, right: 110, bottom: 70 };
        assert_eq!(rect.width(), 100);
        assert_eq!(rect.height(), 50);
        assert!(rect.contains(50, 50));
        assert!(!rect.contains(5, 50));
        assert!(!rect.contains(50, 75));

        let mut gone_view = View::button(10, "Hidden", 14, 0);
        gone_view.visibility = ViewVisibility::Gone;
        gone_view.measure(MeasureSpec::make(100, MeasureMode::Exactly), MeasureSpec::make(100, MeasureMode::Exactly));
        assert_eq!(gone_view.measured_width, 0);
        assert_eq!(gone_view.measured_height, 0);
    }

    #[test]
    fn scroll_view_lays_out_tall_content_and_clamps_scroll_offset() {
        let mut sv = View::new(1, ViewType::ViewGroup { kind: ViewGroupKind::ScrollView, children: Vec::new() });
        let mut child = View::text_view(2, "TallContent", 16, 0xFFFFFFFF);
        child.layout_height = LayoutDimension::Exact(1000);
        sv.add_child(child);

        sv.measure(MeasureSpec::make(300, MeasureMode::Exactly), MeasureSpec::make(400, MeasureMode::Exactly));
        sv.layout(0, 0, 300, 400);
        assert_eq!(sv.max_scroll_y(), 600);

        assert!(sv.dispatch_scroll(150, 200, 250));
        assert_eq!(sv.scroll_y, 250);
        if let ViewType::ViewGroup { children, .. } = &sv.view_type {
            assert_eq!(children[0].bounds.top, -250);
            assert_eq!(children[0].bounds.bottom, 750);
        } else {
            panic!("expected ViewGroup");
        }

        // Clamp at max_scroll_y and 0
        assert!(sv.dispatch_scroll(150, 200, 10_000));
        assert_eq!(sv.scroll_y, 600);
        assert!(sv.dispatch_scroll(150, 200, -10_000));
        assert_eq!(sv.scroll_y, 0);
    }

    #[test]
    fn scroll_view_stacks_multiple_children_and_reports_the_summed_scroll_range() {
        // WHAT THIS IS FOR: a ScrollView with more than one child must stack
        // them down its content column and report a scroll range that covers
        // the whole column. The first version placed every child at the same
        // inner_top -- each child drawn over the one before it -- and took the
        // tallest child's height as the range, so the lower children could be
        // neither seen nor scrolled to.
        let mut sv = View::new(
            1,
            ViewType::ViewGroup {
                kind: ViewGroupKind::ScrollView,
                children: Vec::new(),
            },
        );
        let mut first = View::text_view(2, "First", 16, 0xFFFFFFFF);
        first.layout_height = LayoutDimension::Exact(200);
        let mut second = View::text_view(3, "Second", 16, 0xFFFFFFFF);
        second.layout_height = LayoutDimension::Exact(300);
        sv.add_child(first);
        sv.add_child(second);

        // Viewport 400px tall, content column 500px tall.
        sv.measure(
            MeasureSpec::make(300, MeasureMode::Exactly),
            MeasureSpec::make(400, MeasureMode::Exactly),
        );
        sv.layout(0, 0, 300, 400);

        let (top_first, bottom_first, top_second, bottom_second) =
            if let ViewType::ViewGroup { children, .. } = &sv.view_type {
                (
                    children[0].bounds.top,
                    children[0].bounds.bottom,
                    children[1].bounds.top,
                    children[1].bounds.bottom,
                )
            } else {
                panic!("expected ViewGroup");
            };

        // Stacked, not overlapping: the second child starts where the first ends.
        assert_eq!(top_first, 0);
        assert_eq!(bottom_first, 200);
        assert_eq!(top_second, 200);
        assert_eq!(bottom_second, 500);

        // The range is the summed column (200 + 300) minus the viewport (400).
        assert_eq!(sv.max_scroll_y(), 100);

        // Scrolling to the end of that range lands the last child's bottom on
        // the viewport's bottom edge, so nothing is left below the fold.
        assert!(sv.dispatch_scroll(150, 200, 10_000));
        assert_eq!(sv.scroll_y, 100);
        if let ViewType::ViewGroup { children, .. } = &sv.view_type {
            assert_eq!(children[0].bounds.top, -100);
            assert_eq!(children[1].bounds.top, 100);
            assert_eq!(children[1].bounds.bottom, 400);
        } else {
            panic!("expected ViewGroup");
        }

        // Scrolling back to the top restores the stacked layout.
        assert!(sv.dispatch_scroll(150, 200, -10_000));
        assert_eq!(sv.scroll_y, 0);
        if let ViewType::ViewGroup { children, .. } = &sv.view_type {
            assert_eq!(children[0].bounds.top, 0);
            assert_eq!(children[1].bounds.top, 200);
        } else {
            panic!("expected ViewGroup");
        }
    }

    #[test]
    fn toast_overlay_draws_over_the_presenting_surface_content() {
        // WHAT THIS IS FOR: `Toast.show` used to record the message in the VM
        // and stop there -- nothing drew it, so the application was told its
        // toast was on screen and no person could see it. The overlay is
        // therefore emitted by the presenting view itself, after its own
        // content, so the message reaches the buffer the compositor scans
        // out.
        let mut root = View::linear_layout(1, true);
        root.layout_width = LayoutDimension::MatchParent;
        root.layout_height = LayoutDimension::MatchParent;
        root.background_color = Some(0xFF181818);
        root.add_child(View::text_view(2, "Settings", 16, 0xFFFFFFFF));
        root.measure(MeasureSpec::exactly(300), MeasureSpec::exactly(400));
        root.layout(0, 0, 300, 400);

        let mut plain = DrawList::new();
        root.draw(&mut plain);
        assert_eq!(
            plain
                .ops()
                .iter()
                .filter(|op| matches!(op, DrawOp::DrawText { .. }))
                .count(),
            1,
            "before a toast is shown, only the application's own text is drawn"
        );

        root.show_toast_overlay("Saved to Gallery");
        let mut with_toast = DrawList::new();
        root.draw(&mut with_toast);

        let toast_drawn = with_toast.ops().iter().enumerate().any(|(idx, op)| {
            matches!(op, DrawOp::DrawText { text, .. } if text == "Saved to Gallery")
                && idx
                    > with_toast
                        .ops()
                        .iter()
                        .position(|o| matches!(o, DrawOp::DrawText { text, .. } if text == "Settings"))
                        .unwrap_or(usize::MAX)
        });
        assert!(
            toast_drawn,
            "the toast must be drawn, and after the application's own text so it lands on top"
        );

        let plate = with_toast
            .ops()
            .iter()
            .find_map(|op| match op {
                DrawOp::FillRect { y, height, .. } if *height == 48 => Some(*y),
                _ => None,
            });
        assert_eq!(
            plate,
            Some(352),
            "the toast plate sits against the bottom of the presenting surface"
        );
    }

    #[test]
    fn toast_overlay_survives_a_scroll_view_presenting_surface() {
        // WHY this case is separate: `View::draw` returns early for a
        // ScrollView root after popping its clip, and a toast drawn before
        // that pop would be cut off by the container's own bounds.
        let mut root = View::new(
            1,
            ViewType::ViewGroup {
                kind: ViewGroupKind::ScrollView,
                children: Vec::new(),
            },
        );
        root.add_child(View::text_view(2, "Long list", 16, 0xFFFFFFFF));
        root.measure(MeasureSpec::exactly(300), MeasureSpec::exactly(400));
        root.layout(0, 0, 300, 400);
        root.show_toast_overlay("Synced");

        let mut dl = DrawList::new();
        root.draw(&mut dl);
        let toast_idx = dl
            .ops()
            .iter()
            .position(|op| matches!(op, DrawOp::DrawText { text, .. } if text == "Synced"));
        let pop_idx = dl.ops().iter().position(|op| matches!(op, DrawOp::PopClip));
        assert!(toast_idx.is_some(), "the toast must be drawn");
        assert!(
            toast_idx > pop_idx,
            "the toast must be drawn outside the ScrollView's clip"
        );
    }

    #[test]
    fn edit_text_tap_focuses_and_accepts_keyboard_input_and_backspace() {
        let mut ed = View::new(
            10,
            ViewType::EditText {
                hint: String::from("Type here"),
                text: String::new(),
            },
        );
        ed.is_clickable = true;
        ed.measure(MeasureSpec::make(240, MeasureMode::Exactly), MeasureSpec::make(48, MeasureMode::Exactly));
        ed.layout(10, 20, 250, 68);

        // Key before focus is ignored
        assert!(!ed.dispatch_key_event('a'));

        // Tap focuses EditText
        assert!(ed.dispatch_touch_event(&MotionEvent {
            action: MotionAction::Up,
            x: 50,
            y: 40,
            timestamp_ms: 10,
        }));
        assert!(ed.is_focused);

        assert!(ed.dispatch_key_event('H'));
        assert!(ed.dispatch_key_event('i'));
        assert!(ed.dispatch_key_event('!'));
        assert!(ed.dispatch_key_event('\x08'));
        if let ViewType::EditText { text, .. } = &ed.view_type {
            assert_eq!(text, "Hi");
        } else {
            panic!("expected EditText");
        }
    }

    #[test]
    fn exclusive_focus_transfers_between_edit_texts() {
        let mut root = View::linear_layout(1, true);
        root.layout_width = LayoutDimension::Exact(300);
        root.layout_height = LayoutDimension::Exact(200);

        let mut ed1 = View::new(11, ViewType::EditText { hint: String::from("A"), text: String::new() });
        ed1.is_clickable = true;
        ed1.layout_width = LayoutDimension::Exact(200);
        ed1.layout_height = LayoutDimension::Exact(40);

        let mut ed2 = View::new(12, ViewType::EditText { hint: String::from("B"), text: String::new() });
        ed2.is_clickable = true;
        ed2.layout_width = LayoutDimension::Exact(200);
        ed2.layout_height = LayoutDimension::Exact(40);

        root.add_child(ed1);
        root.add_child(ed2);
        root.measure(MeasureSpec::make(300, MeasureMode::Exactly), MeasureSpec::make(200, MeasureMode::Exactly));
        root.layout(0, 0, 300, 200);

        // Tap first EditText -> only id 11 focused
        assert!(root.dispatch_touch_event(&MotionEvent { action: MotionAction::Up, x: 50, y: 20, timestamp_ms: 1 }));
        assert_eq!(root.focused_edit_text(), Some((11, "")));
        assert!(root.dispatch_key_event('A'));
        assert_eq!(root.focused_edit_text(), Some((11, "A")));

        // Tap second EditText -> focus transfers exclusively to id 12
        assert!(root.dispatch_touch_event(&MotionEvent { action: MotionAction::Up, x: 50, y: 60, timestamp_ms: 2 }));
        assert_eq!(root.focused_edit_text(), Some((12, "")));
        assert!(root.dispatch_key_event('B'));
        assert_eq!(root.focused_edit_text(), Some((12, "B")));
    }

    #[test]
    fn checkbox_switch_toggle_and_progressbar_render() {
        let mut root = View::linear_layout(1, true);
        let cb = View::check_box(2, "Agree", false, 14, 0xFFFFFFFF);
        let sw = View::switch(3, "Wi-Fi", true, 14, 0xFFFFFFFF);
        let pb = View::progress_bar(4, 50, 100);
        root.add_child(cb);
        root.add_child(sw);
        root.add_child(pb);

        root.measure(
            MeasureSpec::make(300, MeasureMode::Exactly),
            MeasureSpec::make(200, MeasureMode::Exactly),
        );
        root.layout(0, 0, 300, 200);

        // Tap CheckBox -> toggles false -> true
        assert!(root.dispatch_touch_event(&MotionEvent { action: MotionAction::Up, x: 10, y: 10, timestamp_ms: 1 }));
        // Tap Switch -> toggles true -> false
        assert!(root.dispatch_touch_event(&MotionEvent { action: MotionAction::Up, x: 10, y: 30, timestamp_ms: 2 }));

        if let ViewType::ViewGroup { children, .. } = &root.view_type {
            assert!(matches!(children[0].view_type, ViewType::CheckBox { checked: true, .. }));
            assert!(matches!(children[1].view_type, ViewType::Switch { checked: false, .. }));
            assert!(matches!(children[2].view_type, ViewType::ProgressBar { progress: 50, max: 100 }));
        } else {
            panic!("expected ViewGroup");
        }

        let mut draw_list = DrawList::new();
        root.draw(&mut draw_list);
        assert!(draw_list.ops().iter().any(|op| matches!(op, DrawOp::FillRect { width: 80, .. })));
    }

    #[test]
    fn seek_bar_drag_and_tap_updates_progress_and_emits_pending_callback() {
        let mut sb = View::seek_bar(9, 0, 100);
        sb.on_seek_change_callback = Some(0x1234);
        sb.measure(MeasureSpec::make(200, MeasureMode::Exactly), MeasureSpec::make(24, MeasureMode::Exactly));
        sb.layout(0, 0, 200, 24);

        assert!(sb.dispatch_touch_event(&MotionEvent { action: MotionAction::Move, x: 100, y: 12, timestamp_ms: 1 }));
        assert_eq!(sb.take_pending_seek_change(), Some((9, 50, 0x1234)));
        assert!(sb.dispatch_touch_event(&MotionEvent { action: MotionAction::Up, x: 150, y: 12, timestamp_ms: 2 }));
        assert_eq!(sb.take_pending_seek_change(), Some((9, 75, 0x1234)));
    }

    #[test]
    fn list_view_tapping_item_emits_pending_item_click_with_position() {
        let mut lv = View::list_view(5);
        lv.on_item_click_callback = Some(0x5678);
        lv.add_child(View::text_view(10, "Row 0", 16, 0xFFFFFFFF));
        lv.add_child(View::text_view(11, "Row 1", 16, 0xFFFFFFFF));

        lv.measure(MeasureSpec::make(200, MeasureMode::Exactly), MeasureSpec::make(200, MeasureMode::Exactly));
        lv.layout(0, 0, 200, 200);

        assert!(lv.dispatch_touch_event(&MotionEvent { action: MotionAction::Up, x: 20, y: 20, timestamp_ms: 1 }));
        assert_eq!(lv.take_pending_item_click(), Some((5, 1, 0x5678)));
    }

    /// A view the dispatcher recorded a touch target on hands that target to
    /// the owner exactly once: the drain is one-shot, like every pending
    /// drain on this struct.
    #[test]
    fn take_pending_touch_target_drains_once_per_recorded_target() {
        let mut root = View::linear_layout(1, true);
        let mut child = View::button(2, "Tap", 14, 0xFF00FF00);
        child.vm_object_id = 77;
        root.add_child(child);
        root.measure(MeasureSpec::make(200, MeasureMode::Exactly), MeasureSpec::make(200, MeasureMode::Exactly));
        root.layout(0, 0, 200, 200);

        // Nothing is pending before any dispatch recorded a target.
        assert_eq!(root.take_pending_touch_target(), None);

        root.pending_touch_target = Some((77, 5));
        assert_eq!(root.take_pending_touch_target(), Some((77, 5)));
        assert_eq!(
            root.take_pending_touch_target(),
            None,
            "the target is delivered exactly once"
        );
    }

    #[test]
    fn dispatch_records_the_vm_backed_consumer_and_its_click_callback() {
        let mut root = View::linear_layout(1, true);
        let mut child = View::button(2, "Tap", 14, 0xFF00FF00);
        child.vm_object_id = 77;
        child.set_on_click_callback(4242);
        root.add_child(child);
        root.measure(
            MeasureSpec::make(200, MeasureMode::Exactly),
            MeasureSpec::make(200, MeasureMode::Exactly),
        );
        root.layout(0, 0, 200, 200);

        assert!(root.dispatch_touch_event(&MotionEvent {
            action: MotionAction::Down,
            x: 10,
            y: 10,
            timestamp_ms: 1,
        }));
        assert_eq!(
            root.take_pending_touch_target(),
            Some((77, 0)),
            "the consuming VM-backed view records itself as the touch target"
        );
        assert_eq!(root.take_pending_click(), None, "a press carries no click yet");

        assert!(root.dispatch_touch_event(&MotionEvent {
            action: MotionAction::Up,
            x: 10,
            y: 10,
            timestamp_ms: 2,
        }));
        assert_eq!(
            root.take_pending_touch_target(),
            Some((77, 0)),
            "the release keeps the same VM-backed target"
        );
        assert_eq!(
            root.take_pending_click(),
            Some(4242),
            "the click callback is recorded alongside the target, not dropped by it"
        );
    }

    /// A view assembled by hand carries no VM object id: `0` means no
    /// override is resolvable, and the native touch handling stands.
    #[test]
    fn hand_assembled_views_carry_no_vm_object_id() {
        let plain = View::new(1, ViewType::Plain);
        assert_eq!(plain.vm_object_id, 0);
        let btn = View::button(2, "Tap", 14, 0xFF00FF00);
        assert_eq!(btn.vm_object_id, 0);
        assert_eq!(btn.pending_touch_target, None);
    }
}

