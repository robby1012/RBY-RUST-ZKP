//! # Debug Client for Zero-Knowledge Proof Authentication
//! 
//! This client provides detailed debugging output for the Chaum-Pedersen zero-knowledge
//! proof authentication protocol. It's designed for developers, researchers, and students
//! who want to understand the step-by-step execution of the cryptographic protocol.
//! 
//! ## Debug Features
//! 
//! - **Cryptographic Parameter Display**: Shows the RFC 5114 parameters being used
//! - **Step-by-Step Protocol Execution**: Detailed logging of each protocol phase
//! - **Intermediate Value Display**: Shows all computed values (y1, y2, r1, r2, k, c, s)
//! - **Binary Data Visualization**: Displays byte representations of cryptographic values
//! - **Server Response Inspection**: Shows complete server responses for analysis
//! 
//! ## Educational Purpose
//! 
//! This client is particularly useful for:
//! - Understanding the mathematical operations in the protocol
//! - Debugging cryptographic implementations
//! - Learning about zero-knowledge proof mechanics
//! - Verifying correct protocol execution
//! 
//! ## Security Note
//! 
//! This debug client reveals sensitive intermediate values including the secret nonce `k`.
//! **DO NOT USE IN PRODUCTION** as it compromises the zero-knowledge property by logging secrets.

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

/// Debug client with comprehensive protocol tracing.
/// 
/// This function implements the complete zero-knowledge proof authentication flow
/// with extensive debugging output. Every cryptographic operation and network
/// interaction is logged with detailed information.
/// 
/// # Debug Output Sections
/// 
/// ## 1. Cryptographic Parameters
/// - Displays RFC 5114 standardized parameters (α, β, p, q)
/// - Shows parameter sizes and binary representations
/// 
/// ## 2. Registration Phase Debug
/// - User input (username and secret)
/// - Computed public values (y1, y2) with binary representations
/// - Server registration response analysis
/// 
/// ## 3. Authentication Phase Debug
/// - Random nonce generation and display
/// - Commitment value computation (r1, r2)
/// - Challenge request and response details
/// - Challenge value analysis
/// - Response computation with intermediate values
/// - Final authentication result
/// 
/// # Mathematical Tracing
/// 
/// The client traces these key computations:
/// - `y1 = α^x mod p`, `y2 = β^x mod p` (registration)
/// - `r1 = α^k mod p`, `r2 = β^k mod p` (challenge)
/// - `s = k - c·x mod q` (response)
/// 
/// # Network Protocol Debug
/// 
/// Shows complete gRPC request/response cycles:
/// - Message serialization details
/// - Server response structure
/// - Authentication session tracking
/// 
/// # Usage Scenarios
/// 
/// ## Protocol Verification
/// Use to verify that the protocol implements the mathematical specification correctly.
/// 
/// ## Implementation Testing
/// Compare intermediate values with reference implementations or test vectors.
/// 
/// ## Educational Demonstration
/// Walk through the protocol step-by-step for learning purposes.
/// 
/// ## Debugging Issues
/// Identify where protocol execution diverges from expected behavior.
/// 
/// # Security Warning
/// 
/// This client logs sensitive cryptographic values including:
/// - The secret nonce `k` (breaks zero-knowledge property)
/// - User secrets (in binary form)
/// - All intermediate cryptographic computations
/// 
/// **NEVER USE THIS CLIENT WITH REAL SECRETS OR IN PRODUCTION ENVIRONMENTS**
#[tokio::main]
async fn main() {
    let mut buf = String::new();
    
    // === CRYPTOGRAPHIC PARAMETER INITIALIZATION ===
    println!("=== CRYPTOGRAPHIC PARAMETERS DEBUG ===");
    
    let (alpha, beta, p, q) = ZKP::get_constants();
    let zkp = ZKP {
        alpha: alpha.clone(),
        beta: beta.clone(),
        p: p.clone(),
        q: q.clone(),
    };
    
    // Debug: Display RFC 5114 standardized parameters
    println!("[DEBUG] RFC 5114 Cryptographic Parameters:");
    println!("[DEBUG] α (alpha) bytes: {:?}", &alpha.to_bytes_be());
    println!("[DEBUG] β (beta) bytes: {:?}", &beta.to_bytes_be());
    println!("[DEBUG] p (prime modulus) bytes: {:?}", &p.to_bytes_be());
    println!("[DEBUG] q (subgroup order) bytes: {:?}\n", &q.to_bytes_be());

    // === SERVER CONNECTION ===
    let mut client = AuthClient::connect("http://localhost:50051")
        .await
        .expect("could not connect to the server");
    println!("✅ Connected to the server");

    // === USER INPUT AND REGISTRATION PHASE DEBUG ===
    println!("\n=== REGISTRATION PHASE DEBUG ===");
    
    println!("Please provide the username:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the username from stdin");
    let username = buf.trim().to_string();
    buf.clear();

    println!("Please provide the password:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the username from stdin");
    let password = BigUint::from_bytes_be(buf.trim().as_bytes());
    buf.clear();

    // Debug: Show secret conversion
    println!("[DEBUG] User secret conversion:");
    println!("[DEBUG] Password as BigUint: {:?}", password);
    println!("[DEBUG] Password bytes: {:?}", password.to_bytes_be());

    // Compute public commitment values with debug output
    println!("\n[DEBUG] Computing public commitment values...");
    let (y1, y2) = zkp.compute_pair(&password);
    
    println!("[DEBUG] Public commitment computation results:");
    println!("[DEBUG] y1 = α^x mod p");
    println!("[DEBUG] y1 (value): {:?}", y1);
    println!("[DEBUG] y1 (bytes): {:?}", &y1.to_bytes_be());
    println!("[DEBUG] y2 = β^x mod p"); 
    println!("[DEBUG] y2 (value): {:?}", y2);
    println!("[DEBUG] y2 (bytes): {:?}", &y2.to_bytes_be());

    // Send registration request with debug
    let request = RegisterRequest {
        user: username.clone(),
        y1: y1.to_bytes_be(),
        y2: y2.to_bytes_be(),
    };

    println!("\n[DEBUG] Sending registration request to server...");
    let _response = client
        .register(request)
        .await
        .expect("Could not register in server");
    
    println!("[DEBUG] Server registration response: {:?}", &_response);
    println!("✅ Registration was successful");

    // === AUTHENTICATION PHASE DEBUG ===
    println!("\n=== AUTHENTICATION PHASE DEBUG ===");
    
    println!("[DEBUG] Registration complete. Starting authentication flow...");
    println!("Enter your password for verification:");
    stdin()
        .read_line(&mut buf)
        .expect("Could not get the username from stdin");
    let password = BigUint::from_bytes_be(buf.trim().as_bytes());
    buf.clear();

    // === CHALLENGE GENERATION DEBUG ===
    println!("\n=== CHALLENGE GENERATION DEBUG ===");
    
    let k = ZKP::generate_random_number_below(&q);
    println!("[DEBUG] Generated random nonce k:");
    println!("[DEBUG] k (secret nonce): {:?}", &k);
    println!("[DEBUG] k (bytes): {:?}", &k.to_bytes_be());
    println!("[DEBUG] ⚠️  WARNING: k is secret and should not be revealed in production!");

    let (r1, r2) = zkp.compute_pair(&k);
    
    println!("\n[DEBUG] Challenge commitment computation:");
    println!("[DEBUG] r1 = α^k mod p");
    println!("[DEBUG] r1 (value): {:?}", r1);
    println!("[DEBUG] r1 (bytes): {:?}", &r1.to_bytes_be());
    println!("[DEBUG] r2 = β^k mod p");
    println!("[DEBUG] r2 (value): {:?}", r2);
    println!("[DEBUG] r2 (bytes): {:?}", &r2.to_bytes_be());

    println!("\n[DEBUG] Sending challenge request to server...");

    let request = AuthenticationChallengeRequest {
        user: username,
        r1: r1.to_bytes_be(),
        r2: r2.to_bytes_be(),
    };

    let response = client
        .create_authentication_challenge(request)
        .await
        .expect("Could not request challenge to server")
        .into_inner();
    
    println!("[DEBUG] ✅ Server responded with challenge");

    // === CHALLENGE RESPONSE DEBUG ===
    println!("\n=== CHALLENGE RESPONSE DEBUG ===");
    
    let auth_id = response.auth_id;
    let c = BigUint::from_bytes_be(&response.c);
    
    println!("[DEBUG] Challenge details:");
    println!("[DEBUG] auth_id: {}", &auth_id);
    println!("[DEBUG] c (challenge): {:?}", c);
    println!("[DEBUG] c (bytes): {:?}", &c.to_bytes_be());

    // === RESPONSE COMPUTATION DEBUG ===
    println!("\n=== RESPONSE COMPUTATION DEBUG ===");
    
    println!("[DEBUG] Computing zero-knowledge proof response...");
    println!("[DEBUG] Formula: s = k - c·x mod q");
    println!("[DEBUG] Where:");
    println!("[DEBUG]   k = {} (secret nonce)", k);
    println!("[DEBUG]   c = {} (server challenge)", c);
    println!("[DEBUG]   x = {} (user secret)", password);
    println!("[DEBUG]   q = {} (subgroup order)", q);

    let s = zkp.solve(&k, &c, &password);
    
    println!("\n[DEBUG] Response computation result:");
    println!("[DEBUG] s (response): {:?}", &s);
    println!("[DEBUG] s (bytes): {:?}", &s.to_bytes_be());

    // === VERIFICATION SUBMISSION DEBUG ===
    println!("\n=== VERIFICATION SUBMISSION DEBUG ===");
    
    let request = AuthenticationAnswerRequest {
        auth_id,
        s: s.to_bytes_be(),
    };

    println!("[DEBUG] Sending proof response to server...");
    let response = client
        .verify_authentication(request)
        .await
        .expect("Could not verify authentication in server")
        .into_inner();
    
    println!("[DEBUG] Server verification response: {:?}", &response);

    // === FINAL RESULT ===
    println!("\n=== AUTHENTICATION RESULT ===");
    println!("✅ Authentication successful! Session ID: {}", response.session_id);
    
    println!("\n=== PROTOCOL COMPLETION DEBUG ===");
    println!("[DEBUG] Zero-knowledge proof protocol completed successfully");
    println!("[DEBUG] The server verified proof of secret knowledge without learning the secret");
    println!("[DEBUG] Session established with ID: {}", response.session_id);
}
