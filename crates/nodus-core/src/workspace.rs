use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::hlc::HlcTimestamp;

pub const MAX_SPLIT_PANES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkspaceMode {
    Focus,
    Split,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitAxis {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SplitNode {
    Leaf {
        pane_id: Uuid,
        host_id: Option<Uuid>,
        title: String,
    },
    Split {
        axis: SplitAxis,
        ratio: f32,
        first: Box<SplitNode>,
        second: Box<SplitNode>,
    },
}

impl SplitNode {
    pub fn single(host_id: Option<Uuid>, title: impl Into<String>) -> Self {
        Self::Leaf {
            pane_id: Uuid::now_v7(),
            host_id,
            title: title.into(),
        }
    }

    pub fn pane_count(&self) -> usize {
        match self {
            SplitNode::Leaf { .. } => 1,
            SplitNode::Split { first, second, .. } => first.pane_count() + second.pane_count(),
        }
    }

    pub fn leaf_ids(&self) -> Vec<Uuid> {
        let mut out = Vec::new();
        self.collect_leaf_ids(&mut out);
        out
    }

    fn collect_leaf_ids(&self, out: &mut Vec<Uuid>) {
        match self {
            SplitNode::Leaf { pane_id, .. } => out.push(*pane_id),
            SplitNode::Split { first, second, .. } => {
                first.collect_leaf_ids(out);
                second.collect_leaf_ids(out);
            }
        }
    }

    /// Split `target_pane_id` into two panes, enforcing `MAX_SPLIT_PANES = 16`.
    /// Returns the newly created `pane_id`.
    pub fn split_pane(
        &mut self,
        target_pane_id: Uuid,
        axis: SplitAxis,
        new_host_id: Option<Uuid>,
        new_title: impl Into<String>,
    ) -> Result<Uuid> {
        self.split_pane_with_id(target_pane_id, Uuid::now_v7(), axis, new_host_id, new_title)
    }

    pub fn split_pane_with_id(
        &mut self,
        target_pane_id: Uuid,
        new_id: Uuid,
        axis: SplitAxis,
        new_host_id: Option<Uuid>,
        new_title: impl Into<String>,
    ) -> Result<Uuid> {
        if self.pane_count() >= MAX_SPLIT_PANES {
            return Err(CoreError::MaxSplitPanesReached {
                max: MAX_SPLIT_PANES,
            });
        }
        let new_leaf = SplitNode::Leaf {
            pane_id: new_id,
            host_id: new_host_id,
            title: new_title.into(),
        };
        if !self.replace_leaf_with_split(target_pane_id, axis, new_leaf) {
            return Err(CoreError::PaneNotFound(target_pane_id));
        }
        Ok(new_id)
    }

    fn replace_leaf_with_split(
        &mut self,
        target_pane_id: Uuid,
        axis: SplitAxis,
        new_leaf: SplitNode,
    ) -> bool {
        match self {
            SplitNode::Leaf { pane_id, .. } if *pane_id == target_pane_id => {
                let placeholder = SplitNode::Leaf {
                    pane_id: Uuid::nil(),
                    host_id: None,
                    title: String::new(),
                };
                let existing = std::mem::replace(self, placeholder);
                *self = SplitNode::Split {
                    axis,
                    ratio: 0.5,
                    first: Box::new(existing),
                    second: Box::new(new_leaf),
                };
                true
            }
            SplitNode::Leaf { .. } => false,
            SplitNode::Split { first, second, .. } => {
                first.replace_leaf_with_split(target_pane_id, axis, new_leaf.clone())
                    || second.replace_leaf_with_split(target_pane_id, axis, new_leaf)
            }
        }
    }

    /// Close a pane and collapse its parent split node.
    pub fn close_pane(&mut self, target_pane_id: Uuid) -> Result<()> {
        if self.pane_count() <= 1 {
            return match self {
                SplitNode::Leaf { pane_id, .. } if *pane_id == target_pane_id => {
                    Err(CoreError::CannotCloseLastPane)
                }
                _ => Err(CoreError::PaneNotFound(target_pane_id)),
            };
        }
        if !self.remove_leaf(target_pane_id) {
            return Err(CoreError::PaneNotFound(target_pane_id));
        }
        Ok(())
    }

    fn remove_leaf(&mut self, target_pane_id: Uuid) -> bool {
        match self {
            SplitNode::Leaf { .. } => false,
            SplitNode::Split { first, second, .. } => {
                if matches!(first.as_ref(), SplitNode::Leaf { pane_id, .. } if *pane_id == target_pane_id)
                {
                    let placeholder = SplitNode::Leaf {
                        pane_id: Uuid::nil(),
                        host_id: None,
                        title: String::new(),
                    };
                    let sibling = std::mem::replace(second.as_mut(), placeholder);
                    *self = sibling;
                    return true;
                }
                if matches!(second.as_ref(), SplitNode::Leaf { pane_id, .. } if *pane_id == target_pane_id)
                {
                    let placeholder = SplitNode::Leaf {
                        pane_id: Uuid::nil(),
                        host_id: None,
                        title: String::new(),
                    };
                    let sibling = std::mem::replace(first.as_mut(), placeholder);
                    *self = sibling;
                    return true;
                }
                first.remove_leaf(target_pane_id) || second.remove_leaf(target_pane_id)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub name: String,
    pub mode: WorkspaceMode,
    pub layout: SplitNode,
    pub active_pane_id: Uuid,
    pub broadcast_enabled: bool,
    pub broadcast_excluded_panes: Vec<Uuid>,
    pub updated_hlc: HlcTimestamp,
    pub deleted: bool,
}
