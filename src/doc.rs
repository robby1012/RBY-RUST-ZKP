//! # ZKP Chaum-Pedersen Authentication Library
//! 
//! A comprehensive implementation of the Chaum-Pedersen zero-knowledge proof protocol
//! for cryptographically secure authentication without revealing user secrets.
//! 
//! ## Overview
//! 
//! This library provides a complete zero-knowledge proof authentication system using
//! the Chaum-Pedersen protocol. Users can prove knowledge of a secret to a server
//! without ever transmitting that secret over the network.
//! 
//! ## Key Features
//! 
//! - **Zero-Knowledge Authentication**: Prove secret knowledge without revelation
//! - **Chaum-Pedersen Protocol**: Industry-standard discrete logarithm equality proof  
//! - **gRPC Interface**: Modern, efficient client-server communication
//! - **RFC 5114 Compliance**: Standardized 2048-bit cryptographic parameters
//! - **Multiple Storage Backends**: In-memory and Redis implementations
//! - **Production Ready**: Comprehensive error handling and security considerations
//! 
//! ## Mathematical Foundation
//! 
//! The protocol allows a prover to demonstrate knowledge of a discrete logarithm `x` such that:
//! 
//! ```text
//! y₁ = α^x (mod p)
//! y₂ = β^x (mod p)
//! ```
//! 
//! Where:
//! - `α` and `β` are generators of a prime-order subgroup
//! - `p` is a large prime modulus (2048 bits)
//! - `q` is the prime order of the subgroup (256 bits)
//! - `x` is the secret known only to the prover
//! 
//! ## Protocol Phases
//! 
//! ### 1. Registration
//! ```text
//! Client → Server: username, y₁ = α^x mod p, y₂ = β^x mod p
//! ```
//! 
//! ### 2. Challenge
//! ```text
//! Client → Server: r₁ = α^k mod p, r₂ = β^k mod p (k is random)
//! Server → Client: challenge c, auth_id
//! ```
//! 
//! ### 3. Verification
//! ```text
//! Client → Server: s = k - c·x mod q
//! Server → Client: session_id (if verification succeeds)
//! ```
//! 
//! ## Quick Start
//! 
//! ### Basic Usage
//! 
//! ```rust
//! use zkp_chaum_pedersen::ZKP;
//! use num_bigint::BigUint;
//! 
//! // Initialize with RFC 5114 parameters
//! let (alpha, beta, p, q) = ZKP::get_constants();
//! let zkp = ZKP { alpha, beta, p, q: q.clone() };
//! 
//! // Generate a secret
//! let secret = ZKP::generate_random_number_below(&q);
//! 
//! // Registration: compute public values
//! let (y1, y2) = zkp.compute_pair(&secret);
//! 
//! // Authentication: generate commitment
//! let k = ZKP::generate_random_number_below(&q);
//! let (r1, r2) = zkp.compute_pair(&k);
//! 
//! // Receive challenge 'c' from server, then compute response
//! let challenge = ZKP::generate_random_number_below(&q);
//! let response = zkp.solve(&k, &challenge, &secret);
//! 
//! // Verify the proof
//! let is_valid = zkp.verify(&r1, &r2, &y1, &y2, &challenge, &response);
//! assert!(is_valid);
//! ```
//! 
//! ### gRPC Client Example
//! 
//! ```rust,no_run
//! use zkp_chaum_pedersen::zkp_auth::{auth_client::AuthClient, RegisterRequest};
//! use zkp_chaum_pedersen::ZKP;
//! use num_bigint::BigUint;
//! 
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let mut client = AuthClient::connect("http://localhost:50051").await?;
//!     
//!     let (alpha, beta, p, q) = ZKP::get_constants();
//!     let zkp = ZKP { alpha, beta, p, q };
//!     
//!     let secret = ZKP::generate_random_number_below(&zkp.q);
//!     let (y1, y2) = zkp.compute_pair(&secret);
//!     
//!     // Register user
//!     let request = RegisterRequest {
//!         user: "alice".to_string(),
//!         y1: y1.to_bytes_be(),
//!         y2: y2.to_bytes_be(),
//!     };
//!     client.register(request).await?;
//!     
//!     println!("Registration successful!");
//!     Ok(())
//! }
//! ```
//! 
//! ## Security Properties
//! 
//! ### Cryptographic Security
//! 
//! - **Completeness**: Honest provers can always convince honest verifiers
//! - **Soundness**: Malicious provers cannot convince verifiers without the secret  
//! - **Zero-Knowledge**: Verifiers learn nothing about the secret beyond its existence
//! 
//! ### Implementation Security
//! 
//! - **Memory Safety**: Rust's ownership system prevents common vulnerabilities
//! - **Side-Channel Resistance**: Uses constant-time operations where possible
//! - **Secure Randomness**: All cryptographic randomness uses OS entropy sources
//! - **Input Validation**: Comprehensive validation of all network inputs
//! 
//! ## Available Binaries
//! 
//! This crate provides several binary targets:
//! 
//! | Binary | Purpose | Use Case |
//! |--------|---------|----------|
//! | `server` | In-memory authentication server | Development, testing |
//! | `server_redis` | Redis-backed authentication server | Production, scalability |
//! | `client` | Complete registration + login flow | New user onboarding |
//! | `login` | Authentication-only client | Existing user login |
//! | `client_debug` | Detailed protocol debugging | Development, education |
//! 
//! ### Running the Server
//! 
//! ```bash
//! # In-memory server (development)
//! cargo run --bin server
//! 
//! # Redis-backed server (production)
//! cargo run --bin server_redis
//! ```
//! 
//! ### Running Clients
//! 
//! ```bash
//! # Complete registration and login
//! cargo run --bin client
//! 
//! # Login only (for registered users)
//! cargo run --bin login
//! 
//! # Debug client with detailed output
//! cargo run --bin client_debug
//! ```
//! 
//! ## Production Deployment
//! 
//! ### Docker Support
//! 
//! ```bash
//! # Build and start services
//! docker-compose up -d --build
//! 
//! # Access container
//! docker exec -it zkp-server bash
//! cd /zkp-server/target/release
//! ./client
//! ```
//! 
//! ### Security Considerations
//! 
//! - **TLS Termination**: Always use TLS in production environments
//! - **Rate Limiting**: Implement authentication attempt rate limiting
//! - **Audit Logging**: Log all authentication attempts for monitoring
//! - **Key Rotation**: Consider periodic rotation of system parameters
//! 
//! ## Performance Characteristics
//! 
//! | Operation | Time Complexity | Typical Duration |
//! |-----------|----------------|------------------|
//! | Registration | O(log p) | ~2ms |
//! | Challenge | O(log p) | ~2ms |
//! | Verification | O(log p) | ~4ms |
//! 
//! ## Standards Compliance
//! 
//! - **RFC 5114**: Additional Diffie-Hellman Groups for Use with IETF Standards
//! - **gRPC**: High-performance RPC framework
//! - **Protocol Buffers**: Efficient serialization format
//! 
//! ## References
//! 
//! - [Chaum-Pedersen Protocol Paper](https://link.springer.com/chapter/10.1007/3-540-46766-1_9)
//! - [RFC 5114](https://tools.ietf.org/html/rfc5114)
//! - [Zero-Knowledge Proofs Introduction](https://blog.cryptographyengineering.com/)
//! 
//! ## License
//! 
//! This project is licensed under the MIT License.

#![warn(missing_docs)]
#![warn(rustdoc::missing_doc_code_examples)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub use crate::lib::*;

/// Zero-knowledge proof authentication using Chaum-Pedersen protocol
pub mod lib;

/// Generated Protocol Buffer definitions for gRPC
pub mod zkp_auth {
    include!("zkp_auth.rs");
}
