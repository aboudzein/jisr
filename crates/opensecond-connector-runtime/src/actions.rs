//! Idempotent outbound action dispatch with persisted receipt deduplication.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use opensecond_connector_core::{
    ActionConnector, ActionReceipt, ActionRequest, ConnectorError, CoreError, SecretStore,
    StateStore, StoreError,
};
use thiserror::Error;

/// Errors returned by [`ActionDispatcher`] and runtime action execution.
#[derive(Debug, Error)]
pub enum ActionError {
    /// Requested connector ID has not been registered for outbound actions.
    #[error("action connector `{0}` is not registered")]
    UnknownConnector(String),
    /// Request failed validation before reaching the connector.
    #[error("invalid action request: {0}")]
    InvalidRequest(#[from] CoreError),
    /// Underlying [`ActionConnector`] execution failed.
    #[error("connector execution failed: {0}")]
    Connector(#[from] ConnectorError),
    /// Persisting or querying idempotency receipts failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Outcome of executing an outbound [`ActionRequest`] with idempotency protection.
#[derive(Debug, Clone, PartialEq)]
pub enum ActionOutcome {
    /// Action executed against the upstream connector and its receipt was persisted.
    Executed {
        /// Newly created provider receipt.
        receipt: ActionReceipt,
    },
    /// Action matched a previously persisted receipt and was not executed again.
    Deduplicated {
        /// Stored receipt returned from the prior execution.
        receipt: ActionReceipt,
    },
}

impl ActionOutcome {
    /// Returns the underlying [`ActionReceipt`] whether newly executed or deduplicated.
    pub const fn receipt(&self) -> &ActionReceipt {
        match self {
            Self::Executed { receipt } | Self::Deduplicated { receipt } => receipt,
        }
    }
}

/// Executes outbound [`ActionRequest`]s through registered [`ActionConnector`]s with
/// durable receipt deduplication in [`StateStore`].
pub struct ActionDispatcher<S, C> {
    state: Arc<S>,
    secrets: Arc<C>,
    connectors: BTreeMap<String, Arc<dyn ActionConnector>>,
}

impl<S, C> fmt::Debug for ActionDispatcher<S, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionDispatcher")
            .field("connectors", &self.connectors.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<S, C> ActionDispatcher<S, C>
where
    S: StateStore,
    C: SecretStore,
{
    /// Constructs a new [`ActionDispatcher`] backed by `state` and `secrets`.
    pub fn new(state: Arc<S>, secrets: Arc<C>) -> Self {
        Self {
            state,
            secrets,
            connectors: BTreeMap::new(),
        }
    }

    /// Registers an [`ActionConnector`] after validating its manifest.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the connector's manifest has empty required fields.
    pub fn register_connector(
        &mut self,
        connector: Arc<dyn ActionConnector>,
    ) -> Result<(), CoreError> {
        connector.manifest().validate()?;
        self.connectors
            .insert(connector.manifest().id.clone(), connector);
        Ok(())
    }

    /// Executes `request` through `connector_id`, returning an existing receipt if
    /// `(request.tenant, request.idempotency_key)` was already committed.
    ///
    /// # Errors
    ///
    /// Returns [`ActionError`] if validation fails, `connector_id` is unknown, the
    /// connector returns an error, or persistence fails.
    pub async fn execute(
        &self,
        connector_id: &str,
        request: &ActionRequest,
    ) -> Result<ActionOutcome, ActionError> {
        let Some(connector) = self.connectors.get(connector_id) else {
            return Err(ActionError::UnknownConnector(connector_id.to_owned()));
        };
        execute_action_with(
            connector.as_ref(),
            request,
            self.state.as_ref(),
            self.secrets.as_ref(),
        )
        .await
    }
}

pub(crate) async fn execute_action_with<S, C>(
    connector: &dyn ActionConnector,
    request: &ActionRequest,
    state: &S,
    secrets: &C,
) -> Result<ActionOutcome, ActionError>
where
    S: StateStore,
    C: SecretStore,
{
    request.tenant.validate()?;
    if request.idempotency_key.trim().is_empty() {
        return Err(ActionError::InvalidRequest(CoreError::EmptyField(
            "action.idempotency_key",
        )));
    }
    if request.action.trim().is_empty() {
        return Err(ActionError::InvalidRequest(CoreError::EmptyField(
            "action.action",
        )));
    }

    if let Some(receipt) = state
        .get_action_receipt(&request.tenant, &request.idempotency_key)
        .await?
    {
        return Ok(ActionOutcome::Deduplicated { receipt });
    }

    let receipt = connector.execute(request, secrets).await?;
    state
        .put_action_receipt(&request.tenant, &request.idempotency_key, &receipt)
        .await?;
    Ok(ActionOutcome::Executed { receipt })
}
