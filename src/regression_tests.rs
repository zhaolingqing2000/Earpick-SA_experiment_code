use super::*;

struct Session {
    registry: Registry,
    context: Context,
    rng: StdRng,
    states: Vec<State>,
    view: Vec<R1>,
}

impl Session {
    fn new() -> Self {
        let mut rng = seeded(20261209);
        let registry = Registry::new(4, &mut rng);
        let context = Context::new(&registry, session_id(4, 0));
        let states: Vec<_> = (0..4)
            .map(|i| sign1(Mode::SA, &registry, &context, i, &mut rng))
            .collect();
        let view = states.iter().map(|state| state.first().clone()).collect();
        Self { registry, context, rng, states, view }
    }

    fn derived(&self) -> Derived {
        derive(Mode::SA, &self.registry, &self.context, &self.view).expect("valid test view")
    }

    fn sign(&mut self, i: usize) -> R2 {
        sign2(
            Mode::SA, &self.registry, &self.context, &self.view, &mut self.states[i],
            &mut self.rng,
        )
        .expect("unused state under the valid test view")
    }

    fn authenticate(&mut self, message: &mut R2, owner: usize, credential_branch: usize) {
        let commitment = &self.view[owner].commitments[credential_branch];
        let base = &self.context.u[credential_branch];
        let opening = self.states[owner].openings[credential_branch];
        message.tag = Some(make_auth(
            &self.context, message, commitment, base, opening, &mut self.rng,
        ));
    }

    fn reprove_r1(&mut self, message: &mut R1) {
        let nonce = random_scalar(&mut self.rng);
        message.a = nonce * G;
        message.e_point = nonce * self.context.d;
        let challenge = r1_challenge(Mode::SA, &self.registry, &self.context, message);
        message.response = nonce + challenge * self.registry.shares[message.i];
    }
}

#[test]
fn authenticated_wrong_branch_and_challenge_are_attributable() {
    let mut session = Session::new();
    let responses: Vec<_> = (0..4).map(|i| session.sign(i)).collect();
    let derived = session.derived();
    let dormant = 1 - derived.b;
    for (claimed_branch, claimed_challenge) in [
        (dormant, derived.c),
        (derived.b, derived.c + Scalar::ONE),
        (dormant, derived.c + Scalar::ONE),
    ] {
        let mut faulty = responses[0].clone();
        faulty.b = claimed_branch;
        faulty.c = claimed_challenge;
        session.authenticate(&mut faulty, 0, dormant);
        assert!(verify_auth(
            &session.context, &faulty, &session.view[0].commitments[dormant],
            &session.context.u[dormant],
        ));
        assert!(!verify_local(&session.registry, &session.context, &session.view, &faulty, &derived));
        assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &faulty), Some(0));
        let mut invalid_responses = responses.clone();
        invalid_responses[0] = faulty;
        assert!(combine(Mode::SA, &session.registry, &session.context, &session.view, &invalid_responses).is_none());
    }
}

#[test]
fn invalid_evidence_rejects_wrong_digest_credential_identity_and_context() {
    let mut session = Session::new();
    let response = session.sign(0);
    let derived = session.derived();
    let dormant = 1 - derived.b;
    let mut faulty = response.clone();
    faulty.z += Scalar::ONE;
    session.authenticate(&mut faulty, 0, dormant);
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &faulty), Some(0));
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &response), None);

    let mut wrong_digest = faulty.clone();
    wrong_digest.v[0] ^= 1;
    session.authenticate(&mut wrong_digest, 0, dormant);
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &wrong_digest), None);

    let mut wrong_credential = faulty.clone();
    wrong_credential.b = dormant;
    // The response's claimed branch must not select the dormant credential.
    session.authenticate(&mut wrong_credential, 0, derived.b);
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &wrong_credential), None);

    let mut wrong_identity = faulty.clone();
    wrong_identity.i = 1;
    session.authenticate(&mut wrong_identity, 0, dormant);
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &wrong_identity), None);

    let other_context = Context::new(&session.registry, session_id(4, 1));
    assert_eq!(judge_invalid(&session.registry, &other_context, &session.view, &faulty), None);

    let mut invalid_proof = faulty.clone();
    invalid_proof.tag.as_mut().unwrap().alpha += Scalar::ONE;
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &invalid_proof), None);

    let mut noncanonical_branch = faulty.clone();
    noncanonical_branch.b += 256;
    assert_eq!(judge_invalid(&session.registry, &session.context, &session.view, &noncanonical_branch), None);
}

#[test]
fn judge_rejects_out_of_set_r1_even_with_valid_registered_share_proofs() {
    let mut session = Session::new();
    let mut first = session.view[0].clone();
    let outsider = session.view.len();
    first.i = outsider;
    first.z = session.registry.shares[outsider] * session.context.d;
    session.reprove_r1(&mut first);
    let mut conflicting = first.clone();
    conflicting.commitments[0][0] += G;
    session.reprove_r1(&mut conflicting);
    assert!(!verify_r1(Mode::SA, &session.registry, &session.context, &first));
    assert_eq!(judge_r1_conflict(&session.registry, &session.context, &first, &conflicting), None);
}

#[test]
fn semantic_retries_accept_valid_proof_reencoding_and_reject_invalid_proofs() {
    let mut session = Session::new();
    let mut reproved_view = session.view.clone();
    session.reprove_r1(&mut reproved_view[0]);
    assert_ne!(reproved_view[0].a, session.view[0].a);
    assert_eq!(
        judge_r1_conflict(&session.registry, &session.context, &session.view[0], &reproved_view[0]),
        None,
    );
    assert_eq!(
        derive(Mode::SA, &session.registry, &session.context, &reproved_view).unwrap().v,
        session.derived().v,
    );
    let response = sign2(
        Mode::SA, &session.registry, &session.context, &reproved_view, &mut session.states[0],
        &mut session.rng,
    )
    .expect("valid replacement proof for the cached semantic R1");
    reproved_view[1].response += Scalar::ONE;
    assert!(sign2(
        Mode::SA, &session.registry, &session.context, &reproved_view, &mut session.states[0],
        &mut session.rng,
    ).is_none());

    let retry = session.sign(0);
    assert_eq!(r2_message(&session.context, &response), r2_message(&session.context, &retry));
    let original_tag = response.tag.as_ref().unwrap();
    let retry_tag = retry.tag.as_ref().unwrap();
    assert_eq!(
        (original_tag.e, original_tag.alpha, original_tag.beta),
        (retry_tag.e, retry_tag.alpha, retry_tag.beta),
        "normal retransmission returns the cached proof",
    );

    let mut reauthenticated = retry;
    let dormant = 1 - session.derived().b;
    session.authenticate(&mut reauthenticated, 0, dormant);
    assert_ne!(reauthenticated.tag.as_ref().unwrap().e, original_tag.e);
    assert_eq!(
        judge_r2_conflict(&session.registry, &session.context, &session.view, &response, &reauthenticated),
        None,
    );
    assert_eq!(
        judge_r2_conflict_views(
            &session.registry, &session.context, &session.view, &session.view, &response, &reauthenticated,
        ),
        None,
    );
}

#[test]
fn failed_first_view_permanently_consumes_state() {
    let mut session = Session::new();
    let mut invalid_view = session.view.clone();
    invalid_view[1].response += Scalar::ONE;
    for view in [&invalid_view, &session.view, &invalid_view] {
        assert!(
            sign2(
                Mode::SA, &session.registry, &session.context, view, &mut session.states[0],
                &mut session.rng,
            ).is_none(),
        );
    }
}
