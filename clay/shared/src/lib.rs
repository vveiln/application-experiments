pub use arm::resource_logic::LogicCircuit;
use arm::{
    encryption::{AffinePoint, Ciphertext, SecretKey},
    error::ArmError,
    logic_instance::{AppData, ExpirableBlob, LogicInstance},
    merkle_path::MerklePath,
    nullifier_key::NullifierKey,
    resource::Resource,
    Digest,
    authority::{AuthoritySignature, AuthorityVerifyingKey},
    utils::{bytes_to_words, hash_bytes},
};

use k256::AffinePoint;
use k256::elliptic_curve::group::GroupEncoding;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

pub const AUTH_SIGNATURE_DOMAIN: &[u8] = b"ClayAuthorization";

pub enum DeletionCriterion {
    Immediately = 0,
    Never = 1,
}

macro_rules! ensure {
    ($condition:expr, $error:expr) => {
        if !$condition {
            return Err($error);
        }
    };
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClayWitness {
    pub resource: Resource,
    pub is_consumed: bool,
    pub action_tree_root: Digest,
    pub nullifier_key: Option<NullifierKey>,
    pub auth_signature: Option<AuthoritySignature>,
    pub encryption_opening: Option<EncryptionInfo>,
    pub owner_pk: Option<AuthorityVerifyingKey>,
    pub value_opening: Option<ValueOpening>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValueOpening {
    pub auth_pk: AuthorityVerifyingKey,
    pub receiver_pk: AffinePoint,
}

impl ClayWitness {
    pub fn tag(&self) -> Result<Digest, ArmError> {
        if self.is_consumed {
            let nk = get_ref(&self.nullifier_key, "Nullifier key")?;
            self.resource.nullifier(nk)
        } else {
            Ok(self.resource.commitment())
        }
    }

    pub fn constraint_value(&self) -> Result<(), ArmError> {
        let opening = get_ref(&self.value_opening, "Value opening")?;
        let computed_from_opening = hash_bytes(
            &[
                opening.auth_pk.to_bytes(),
                opening.receiver_pk.to_bytes().to_vec(),
            ]
                .concat());

        ensure!(self.resource.value_ref == computed_from_opening, ArmError::InvalidResourceValueRef);

        Ok(())
    }

    pub fn constraint_label(&self) -> Result<(), ArmError> {
        let owner_pk = get_ref(&self.owner_pk, "Owner's pk")?;
        let label_ref = hash_bytes(&[owner_pk.to_bytes(), "clay_test_application"].concat());

        ensure!(self.resource.label_ref == label_ref, ArmError::ProveFailed("Invalid resource label".to_string()));

        Ok(())
    }

    pub fn verify_signature(&self, pk: &AuthorityVerifyingKey) -> Result<(), ArmError> {
        let auth_sig = get_ref(&self.auth_signature, "Auth signature")?;
        let message = self.action_tree_root.as_bytes();
        let verification_result = pk.verify(AUTH_SIGNATURE_DOMAIN, message, auth_sig);
        ensure!(verification_result.is_ok(), ArmError::InvalidSignature);

        Ok(())
    }

    pub fn constraint_ephemeral(&self) -> Result<(), ArmError> {
        self.constraint_label()?;
        self.verify_signature(&self.owner_pk)?;
    }

    pub fn constraint_persistent_created(&self) -> Result<(Vec<ExpirableBlob>, Vec<ExpirableBlob>), ArmError> {
        self.constraint_value()?;
        self.compute_encrypted_payload()?
    }

    pub fn constraint_persistent_consumed(&self) -> Result<(), ArmError> {
        self.constraint_value()?;
        self.verify_signature(&self.value_opening.auth_pk)?;
    }

    pub fn compute_encrypted_payload(&self) -> Result<(Vec<ExpirableBlob>, Vec<ExpirableBlob>), ArmError> {
        let payload_plaintext = bincode::serialize(self.resource).map_err(|_| ArmError::SerializationError)?;

        let encryption_opening = get_ref(&self.encryption_opening, "Encryption opening")?;
        let nonce = encryption_opening
            .encryption_nonce
            .clone()
            .try_into()
            .map_err(|_| ArmError::InvalidEncryptionNonce);

        let value_opening = get_ref(&self.value_opening, "Value opening")?;

        let ciphertext = Ciphertext::encrypt_with_nonce(
                    &payload_plaintext?,
                    &value_opening.receiver_pk,
                    &encryption_opening.sender_sk,
                    &nonce?)?;

        let resource_blob = ExpirableBlob {
            blob: ciphertext.as_words(),
            deletion_criterion: DeletionCriterion::Never as u32,
        };

        let discovery_blob = ExpirableBlob {
            blob: encryption_opening.discovery_ciphertext.clone(),
            deletion_criterion: DeletionCriterion::Never as u32,
        };

        Ok((
            vec![resource_blob],
            vec![discovery_blob],
        ))

    }

    pub fn constraint_and_compute_payloads(&self) -> Result<(Vec<ExpirableBlob>, Vec<ExpirableBlob>), ArmError>{
        if self.resource.is_ephemeral {
            self.constraint_ephemeral()?;
            return Ok((vec![], vec![]))
        }

        if self.is_consumed {
            self.constraint_persistent_consumed()?;
            return Ok((vec![], vec![]))
        }

        self.constraint_persistent_created()?
    }

    fn get_ref<T>(&self, field: &Option<T>, field_name: &str) -> Result<&T, ArmError> {
         field.as_ref().ok_or(ArmError::MissingField(field_name))
     }
}

impl LogicCircuit for ClayWitness {
    fn constrain(&self) -> Result<LogicInstance, ArmError> {

        let tag = self.tag()?;
        let (resource_payload, discovery_payload) = self.constraint_and_compute_payloads()?;

        // External and application payloads are always empty
        let app_data = AppData {
            resource_payload,
            discovery_payload,
            vec![],
            vec![],
        };

        Ok(LogicInstance {
            tag,
            is_consumed: self.is_consumed,
            root: self.action_tree_root,
            app_data,
        })
    }
}
