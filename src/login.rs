//! # Zero-Knowledge Proof Login Client
//! 
//! This client implements only the authentication (login) portion of the zero-knowledge 
//! proof protocol. It assumes the user has already been registered with the server
//! and focuses solely on the challenge-response authentication flow.
//! 
//! ## Use Case
//! 
//! This client is designed for scenarios where:
//! - User registration has already occurred (via `client.rs` or other means)
//! - Only authentication/login functionality is needed
//! - Separation of registration and login processes is desired
//! 
//! ## Authentication Protocol
//! 
//! 1. **Challenge Request**: Sends commitment values to server
//! 2. **Challenge Response**: Receives challenge from server  
//! 3. **Proof Submission**: Computes and sends zero-knowledge proof
//! 4. **Session Establishment**: Receives session ID upon success

use num_bigint::BigUint;
use std::io::stdin;

pub mod zkp_auth {
    include!("./zkp_auth.rs");
}

use zkp_auth::{
    auth_client::AuthClient, AuthenticationAnswerRequest, AuthenticationChallengeRequest
};
use zkp_chaum_pedersen::ZKP;

/// Login-only client for zero-knowledge proof authentication.
/// 
/// This function implements the authentication portion of the Chaum-Pedersen protocol
/// for users who have already registered with the server. The process involves:
/// 
/// 1. **User Input**: Collects username and secret from user
/// 2. **Commitment**: Generates and sends commitment values to server
/// 3. **Challenge**: Receives cryptographic challenge from server
/// 4. **Response**: Computes and sends zero-knowledge proof
/// 5. **Verification**: Receives session ID if authentication succeeds
/// 
/// # Mathematical Operations
/// 
/// ## Commitment Generation
/// - Generate random nonce: `k ← Z_q`
/// - Compute commitments: `r1 = alpha^k mod p`, `r2 = beta^k mod p`
/// 
/// ## Response Computation  
/// - Receive challenge: `c` from server
/// - Compute response: `s = k - c * x mod q` where `x` is the user's secret
/// 
/// ## Zero-Knowledge Property
/// 
/// The protocol ensures that:
/// - The server can verify the user knows the secret `x`
/// - The server learns nothing about the value of `x`
/// - No information about `x` is transmitted over the network
/// 
/// # Prerequisites
/// 
/// - User must be registered with the server (public values y1, y2 stored)
/// - Server must be running and accessible on localhost:50051
/// - User must provide the same secret used during registration
/// 
/// # Error Scenarios
/// 
/// - **User not found**: Server returns NotFound if username isn't registered
/// - **Invalid proof**: Server returns PermissionDenied if the proof fails verification
/// - **Network errors**: Connection issues will cause the client to panic
#[tokio::main]
async fn main() {
    let mut buf = String::new();
    
    // Initialize cryptographic parameters using RFC 5114 standardized constants
    let (alpha, beta, p, q) = ZKP::get_constants();
    let zkp = ZKP {
        alpha: alpha.clone(),
        beta: beta.clone(),
        p: p.clone(),
        q: q.clone(),
    };

    // Establish secure connection to the authentication server
    let mut client: AuthClient<tonic::transport::Channel> = AuthClient::connect("http://localhost:50051")
        .await
        .expect("could not connect to the server");

    println!("✅ Connected to the server");

    // === USER INPUT PHASE ===
    
    // Collect username for the registered user
    println!("Enter Your username:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get secret from stdin");
    let username = buf.trim().to_string();
    buf.clear();

    // Collect the user's secret (must match the one used during registration)
    // Note: In production, consider using secure input methods that don't echo
    println!("Enter Your Secret:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the username from stdin");
    let password = BigUint::from_bytes_be(buf.trim().as_bytes());
    buf.clear();

    // === CHALLENGE PHASE ===
    
    // Generate a cryptographically secure random nonce for this authentication session
    // This nonce ensures each authentication is unique and prevents replay attacks
    let k = ZKP::generate_random_number_below(&q);
    
    // Compute commitment values using the random nonce
    // r1 = alpha^k mod p, r2 = beta^k mod p
    let (r1, r2) = zkp.compute_pair(&k); 

    // Send authentication challenge request with commitment values
    let request: AuthenticationChallengeRequest = AuthenticationChallengeRequest {
        user: username,
        r1: r1.to_bytes_be(),
        r2: r2.to_bytes_be(),
    }; 

    // Receive challenge response from server
    let response: zkp_auth::AuthenticationChallengeResponse = client
        .create_authentication_challenge(request)
        .await
        .expect("Could not request challenge to server")
        .into_inner();

    // Extract authentication session ID and challenge value
    let auth_id = response.auth_id;
    let c = BigUint::from_bytes_be(&response.c); 

    // === RESPONSE PHASE ===
    
    // Compute the zero-knowledge proof response
    // s = k - c * x mod q, where x is the user's secret
    let s = zkp.solve(&k, &c, &password); 

    // Send the proof response to the server
    let request: AuthenticationAnswerRequest = AuthenticationAnswerRequest {
        auth_id,
        s: s.to_bytes_be(),
    };

    // Receive final authentication result
    let response: zkp_auth::AuthenticationAnswerResponse = client
        .verify_authentication(request)
        .await
        .expect("Could not verify authentication in server")
        .into_inner(); 

    // Display successful authentication with session ID
    println!("✅Logging successful! session_id: {}", response.session_id);
}