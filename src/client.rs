//! # Zero-Knowledge Proof Authentication Client
//! 
//! This client demonstrates the complete flow of zero-knowledge proof authentication
//! using the Chaum-Pedersen protocol. It performs user registration and authentication
//! in a single interactive session.
//! 
//! ## Authentication Flow
//! 
//! 1. **User Input**: Collects username and secret from user
//! 2. **Registration**: Computes and sends public commitment values to server
//! 3. **Authentication**: Performs the challenge-response protocol to prove secret knowledge
//! 4. **Session**: Receives session ID upon successful authentication
//! 
//! ## Security Features
//! 
//! - Uses RFC 5114 standardized cryptographic parameters
//! - Generates cryptographically secure random nonces
//! - Never transmits the user's secret to the server
//! - Employs zero-knowledge proofs for authentication

use num_bigint::BigUint;
use std::io::stdin;

pub mod zkp_auth {
    include!("./zkp_auth.rs");
}

use zkp_auth::{
    auth_client::AuthClient, AuthenticationAnswerRequest, AuthenticationChallengeRequest,
    RegisterRequest,
};
use zkp_chaum_pedersen::ZKP;

/// Main client application for zero-knowledge proof authentication.
/// 
/// This function implements a complete authentication flow including:
/// 
/// 1. **Connection Setup**: Establishes gRPC connection to server
/// 2. **User Registration**: Collects credentials and registers with server  
/// 3. **Authentication**: Performs zero-knowledge proof of secret knowledge
/// 4. **Session Management**: Receives and displays session ID
/// 
/// # Protocol Implementation
/// 
/// ## Registration Phase
/// - User provides username and secret
/// - Client computes `y1 = alpha^x mod p` and `y2 = beta^x mod p`
/// - Client sends public values to server
/// 
/// ## Challenge Phase  
/// - Client generates random nonce `k`
/// - Client computes `r1 = alpha^k mod p` and `r2 = beta^k mod p`
/// - Client sends commitment values, receives challenge `c`
/// 
/// ## Response Phase
/// - Client computes response `s = k - c * x mod q`
/// - Client sends response, receives session ID if valid
/// 
/// # Security Guarantees
/// 
/// - **Zero-Knowledge**: Server learns nothing about the user's secret
/// - **Soundness**: Only users who know the secret can authenticate
/// - **Completeness**: Honest users with correct secrets always authenticate successfully
/// 
/// # Error Handling
/// 
/// The client will panic on network errors or invalid server responses.
/// In production code, these should be handled gracefully.
#[tokio::main]
async fn main() {
    let mut buf = String::new();
    
    // Initialize cryptographic parameters using RFC 5114 constants
    let (alpha, beta, p, q) = ZKP::get_constants();
    let zkp = ZKP {
        alpha: alpha.clone(),
        beta: beta.clone(),
        p: p.clone(),
        q: q.clone(),
    };

    // Establish connection to authentication server
    let mut client = AuthClient::connect("http://localhost:50051")
        .await
        .expect("could not connect to the server");
    println!("Connected to the server");

    // === REGISTRATION PHASE ===
    
    // Collect username from user
    println!("Please provide the username:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the username from stdin");
    let username = buf.trim().to_string();
    buf.clear();

    // Collect secret from user and convert to BigUint
    // Note: In production, consider using secure input methods
    println!("Please provide secret (characters or number):");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the secret from stdin");
    let password = BigUint::from_bytes_be(buf.trim().as_bytes());
    buf.clear();

    // Compute public commitment values: y1 = alpha^x mod p, y2 = beta^x mod p
    let (y1, y2) = zkp.compute_pair(&password); 

    // Send registration request with public values
    let request = RegisterRequest {
        user: username.clone(),
        y1: y1.to_bytes_be(),
        y2: y2.to_bytes_be(),
    };

    let _response = client
        .register(request)
        .await
        .expect("Could not register in server");  
    println!("[debug] Response: {:?}\n",&_response);

    println!("User registration success ✅");

    // === AUTHENTICATION PHASE ===
    
    // Re-collect secret for authentication (simulates separate login session)
    println!("Register Success, Verify Your Password:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the username from stdin");
    let password = BigUint::from_bytes_be(buf.trim().as_bytes());
    buf.clear();

    // Generate random nonce for this authentication session
    let k = ZKP::generate_random_number_below(&q);
    
    // Compute commitment values: r1 = alpha^k mod p, r2 = beta^k mod p
    let (r1, r2) = zkp.compute_pair(&k);

    // Send challenge request with commitment values
    let request = AuthenticationChallengeRequest {
        user: username,
        r1: r1.to_bytes_be(),
        r2: r2.to_bytes_be(),
    };

    // Receive challenge from server
    let response = client
        .create_authentication_challenge(request)
        .await
        .expect("Could not request challenge to server")
        .into_inner();

    let auth_id = response.auth_id;
    let c = BigUint::from_bytes_be(&response.c);

    // Compute response to challenge: s = k - c * x mod q
    let s = zkp.solve(&k, &c, &password);

    // Send response to server
    let request = AuthenticationAnswerRequest {
        auth_id,
        s: s.to_bytes_be(),
    };

    // Receive authentication result
    let response = client
        .verify_authentication(request)
        .await
        .expect("Could not verify authentication in server")
        .into_inner(); 
    println!("[debug] response: {:?}",&response);  

    println!("✅Logging successful! session_id: {}", response.session_id);
}
