//! TicTacToe integration test — stateful contract with terminal payout methods.
//!
//! Tests compile, deploy, join, move, full game flow, and rejection cases
//! using the Runar SDK against a regtest node.
//!
//! **Gating**: all on-chain tests are gated with
//! `#[cfg_attr(not(feature = "regtest"), ignore)]`. They require a local Bitcoin
//! regtest node (see `integration/rust/README.md`). Run with:
//!     cargo test --features regtest
//! Tests without the gate (pure compile/script-size checks) run by default.

use crate::helpers::*;
use runar_lang::sdk::{DeployOptions, RunarContract, SdkValue};

fn deploy_game(
    provider: &mut crate::helpers::LoggingRPCProvider,
    signer: &dyn runar_lang::sdk::Signer,
    player_x_hex: &str,
    bet_amount: i64,
) -> RunarContract {
    let artifact = compile_contract("examples/ts/tic-tac-toe/TicTacToe.runar.ts");
    let mut contract = RunarContract::new(artifact, vec![
        SdkValue::Bytes(player_x_hex.to_string()),
        SdkValue::Int(bet_amount),
    ]);
    contract
        .deploy(provider, signer, &DeployOptions {
            // F-0097: join requires the deploy to hold exactly the bet.
            satoshis: bet_amount,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");
    contract
}

/// Call options whose continuation holds `satoshis`. N-027: join must add
/// exactly the bet to the pot, and deploy_game funds the pot with the bet
/// (F-0097), so a paying join's continuation is 2 * bet.
fn paying(satoshis: i64) -> runar_lang::sdk::CallOptions {
    runar_lang::sdk::CallOptions { satoshis: Some(satoshis), ..Default::default() }
}

// ---------------------------------------------------------------------------
// Compile
// ---------------------------------------------------------------------------

#[test]
fn test_tic_tac_toe_compile() {
    let artifact = compile_contract("examples/ts/tic-tac-toe/TicTacToe.runar.ts");
    assert_eq!(artifact.contract_name, "TicTacToe");
}

// ---------------------------------------------------------------------------
// Deploy
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "regtest"), ignore)]
#[test]
fn test_tic_tac_toe_deploy() {
    skip_if_no_node();

    let artifact = compile_contract("examples/ts/tic-tac-toe/TicTacToe.runar.ts");

    let mut provider = create_provider();
    let player_x = create_wallet();
    let (signer, _wallet) = create_funded_wallet(&mut provider);

    let mut contract = RunarContract::new(artifact, vec![
        SdkValue::Bytes(player_x.pub_key_hex),
        SdkValue::Int(5000),
    ]);

    let (deploy_txid, _tx) = contract
        .deploy(&mut provider, &*signer, &DeployOptions {
            satoshis: 10000,
            change_address: None,
            ..Default::default()
        })
        .expect("deploy failed");
    assert!(!deploy_txid.is_empty());
    assert_eq!(deploy_txid.len(), 64);
}

// ---------------------------------------------------------------------------
// Join — player O enters the game
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "regtest"), ignore)]
#[test]
fn test_tic_tac_toe_join() {
    skip_if_no_node();

    let mut provider = create_provider();
    let (signer_x, player_x_wallet) = create_funded_wallet(&mut provider);
    let (signer_o, player_o_wallet) = create_funded_wallet(&mut provider);

    let mut contract = deploy_game(
        &mut provider,
        &*signer_x,
        &player_x_wallet.pub_key_hex,
        5000,
    );

    // join(opponentPK, sig) — sig is Auto (auto-computed)
    // State auto-computed from ANF IR
    let (txid, _) = contract
        .call(
            "join",
            &[SdkValue::Bytes(player_o_wallet.pub_key_hex.clone()), SdkValue::Auto],
            &mut provider,
            &*signer_o,
            Some(&paying(5000 + 5000)),
        )
        .expect("join failed");
    assert!(!txid.is_empty());
    assert_eq!(txid.len(), 64);
}

// ---------------------------------------------------------------------------
// Move — single move after join
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "regtest"), ignore)]
#[test]
fn test_tic_tac_toe_move() {
    skip_if_no_node();

    let mut provider = create_provider();
    let (signer_x, player_x_wallet) = create_funded_wallet(&mut provider);
    let (signer_o, player_o_wallet) = create_funded_wallet(&mut provider);

    let mut contract = deploy_game(
        &mut provider,
        &*signer_x,
        &player_x_wallet.pub_key_hex,
        5000,
    );

    // Join
    contract
        .call(
            "join",
            &[SdkValue::Bytes(player_o_wallet.pub_key_hex.clone()), SdkValue::Auto],
            &mut provider,
            &*signer_o,
            Some(&paying(5000 + 5000)),
        )
        .expect("join failed");

    // Move: player X plays position 4 (center)
    // State auto-computed from ANF IR
    let (txid, _) = contract
        .call(
            "move",
            &[SdkValue::Int(4), SdkValue::Bytes(player_x_wallet.pub_key_hex.clone()), SdkValue::Auto],
            &mut provider,
            &*signer_x,
            None,
        )
        .expect("move failed");
    assert!(!txid.is_empty());
    assert_eq!(txid.len(), 64);
}

// ---------------------------------------------------------------------------
// Full game — X wins top row with moveAndWin
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "regtest"), ignore)]
#[test]
fn test_tic_tac_toe_full_game() {
    skip_if_no_node();

    let mut provider = create_provider();
    let (signer_x, player_x_wallet) = create_funded_wallet(&mut provider);
    let (signer_o, player_o_wallet) = create_funded_wallet(&mut provider);

    let bet_amount = 1000i64;
    let mut contract = deploy_game(
        &mut provider,
        &*signer_x,
        &player_x_wallet.pub_key_hex,
        bet_amount,
    );

    let px = &player_x_wallet.pub_key_hex;
    let po = &player_o_wallet.pub_key_hex;

    // Join
    contract.call(
        "join",
        &[SdkValue::Bytes(po.clone()), SdkValue::Auto],
        &mut provider, &*signer_o, Some(&paying(bet_amount + bet_amount)),
    ).expect("join failed");

    // X@0, O@3, X@1, O@4 — set up X to win with position 2 (top row)
    contract.call(
        "move",
        &[SdkValue::Int(0), SdkValue::Bytes(px.clone()), SdkValue::Auto],
        &mut provider, &*signer_x, None,
    ).expect("move X@0 failed");

    contract.call(
        "move",
        &[SdkValue::Int(3), SdkValue::Bytes(po.clone()), SdkValue::Auto],
        &mut provider, &*signer_o, None,
    ).expect("move O@3 failed");

    contract.call(
        "move",
        &[SdkValue::Int(1), SdkValue::Bytes(px.clone()), SdkValue::Auto],
        &mut provider, &*signer_x, None,
    ).expect("move X@1 failed");

    contract.call(
        "move",
        &[SdkValue::Int(4), SdkValue::Bytes(po.clone()), SdkValue::Auto],
        &mut provider, &*signer_o, None,
    ).expect("move O@4 failed");

    // Board: X X _ | O O _ | _ _ _ — X plays position 2 to win top row
    // moveAndWin(position, player, sig, changePKH, changeAmount)
    let total_payout = bet_amount * 2;
    let winner_p2pkh = format!("76a914{}88ac", player_x_wallet.pub_key_hash);

    let (txid, _) = contract.call(
        "moveAndWin",
        &[
            SdkValue::Int(2),
            SdkValue::Bytes(px.clone()),
            SdkValue::Auto,
            SdkValue::Bytes("00".repeat(20)),
            SdkValue::Int(0),
        ],
        &mut provider, &*signer_x,
        Some(&runar_lang::sdk::CallOptions {
            terminal_outputs: Some(vec![runar_lang::sdk::TerminalOutput {
                script_hex: winner_p2pkh,
                satoshis: total_payout,
            }]),
            ..Default::default()
        }),
    ).expect("moveAndWin failed");
    assert!(!txid.is_empty());
    assert_eq!(txid.len(), 64);
}

// ---------------------------------------------------------------------------
// Wrong player rejected — player O tries to move on player X's turn
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "regtest"), ignore)]
#[test]
fn test_tic_tac_toe_wrong_player_rejected() {
    skip_if_no_node();

    let mut provider = create_provider();
    let (signer_x, player_x_wallet) = create_funded_wallet(&mut provider);
    let (signer_o, player_o_wallet) = create_funded_wallet(&mut provider);

    let mut contract = deploy_game(
        &mut provider,
        &*signer_x,
        &player_x_wallet.pub_key_hex,
        5000,
    );

    let po = &player_o_wallet.pub_key_hex;

    // Join
    contract.call(
        "join",
        &[SdkValue::Bytes(po.clone()), SdkValue::Auto],
        &mut provider, &*signer_o, Some(&paying(5000 + 5000)),
    ).expect("join failed");

    // Each player passes their own pubkey and signs with it, so checkSig holds
    // and only assertCorrectPlayer (turn == 1 expects X) can refuse O.
    assert_only_change_rejected(&mut provider, (po, &*signer_o), (&player_x_wallet.pub_key_hex, &*signer_x), |provider, (player, signer)| {
        contract.call(
            "move",
            &[SdkValue::Int(4), SdkValue::Bytes(player.clone()), SdkValue::Auto],
            provider, signer, None,
        )
    });
}

// ---------------------------------------------------------------------------
// Join after playing rejected — cannot call join when game is in progress
// ---------------------------------------------------------------------------

#[cfg_attr(not(feature = "regtest"), ignore)]
#[test]
fn test_tic_tac_toe_join_after_playing_rejected() {
    skip_if_no_node();

    let mut provider = create_provider();
    let (signer_x, player_x_wallet) = create_funded_wallet(&mut provider);
    let (signer_o, player_o_wallet) = create_funded_wallet(&mut provider);

    let (intruder_signer, intruder) = create_funded_wallet(&mut provider);

    // The one input is whether player O has joined before the intruder does.
    // status == 0 is the guard that fires, but it cannot be isolated on chain: a
    // joined game holds at least 2 * bet (the continuation never drops below its
    // input), so assert(input == bet) (F-0097) refuses the second join as well.
    // The control shows the join is otherwise valid.
    let deploy = |provider: &mut LoggingRPCProvider, already_joined: bool| {
        let mut contract = deploy_game(provider, &*signer_x, &player_x_wallet.pub_key_hex, 5000);
        if !already_joined {
            return (contract, 5000);
        }
        contract.call(
            "join",
            &[SdkValue::Bytes(player_o_wallet.pub_key_hex.clone()), SdkValue::Auto],
            provider, &*signer_o, Some(&paying(5000 + 5000)),
        ).expect("join failed");
        (contract, 5000 + 5000)
    };
    assert_only_change_rejected_deployed(&mut provider, true, false, deploy, |provider, (mut contract, pot)| {
        contract.call(
            "join",
            &[SdkValue::Bytes(intruder.pub_key_hex.clone()), SdkValue::Auto],
            provider, &*intruder_signer, Some(&paying(pot + 5000)),
        )
    });
}
