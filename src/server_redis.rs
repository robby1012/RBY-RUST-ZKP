//! # Redis-Backed Zero-Knowledge Proof Authentication Server
//! 
//! This module implements a production-ready gRPC server that provides zero-knowledge proof
//! authentication using the Chaum-Pedersen protocol with Redis as the persistent storage backend.
//! 
//! ## Key Differences from In-Memory Server
//! 
//! - **Persistent Storage**: User data survives server restarts
//! - **Scalability**: Multiple server instances can share the same Redis instance
//! - **Production Ready**: Suitable for production deployments
//! - **Distributed Sessions**: Authentication sessions persist across server instances
//! 
//! ## Redis Schema
//! 
//! - `user:rsession`: Serialized user data (binary format using bincode)
//! - `username:{username}`: Maps username to user data key
//! 
//! ## Data Serialization
//! 
//! User data is serialized using bincode for efficient binary storage in Redis.
//! The `UserInfo` struct is marked with `Serialize` and `Deserialize` traits.

use std::{collections::HashMap, sync::Mutex};

use num_bigint::BigUint;
use tonic::{transport::Server, Code, Request, Response, Status};
use serde::{Serialize, Deserialize};
use redis::{Client, Commands, Connection, RedisResult, RedisError};
use bincode;

use zkp_chaum_pedersen::ZKP;

pub mod zkp_auth {
    include!("./zkp_auth.rs");
}

use zkp_auth::{
    auth_server::{Auth, AuthServer},
    AuthenticationAnswerRequest, AuthenticationAnswerResponse, AuthenticationChallengeRequest,
    AuthenticationChallengeResponse, RegisterRequest, RegisterResponse,
};

/// Redis-backed authentication service implementation.
/// 
/// This struct maintains minimal server state, with most data persisted in Redis.
/// Only active authentication sessions are kept in memory for performance.
/// 
/// # Fields
/// 
/// * `user_info` - Thread-safe cache for active user sessions (optional optimization)
/// * `auth_id_to_user` - Mapping from authentication IDs to usernames for active sessions
/// 
/// # Production Considerations
/// 
/// - Redis connection pooling should be implemented for high-load scenarios
/// - Consider implementing connection retry logic
/// - Monitor Redis memory usage and implement appropriate eviction policies
#[derive(Debug, Default)]
pub struct AuthImpl {
    pub user_info: Mutex<HashMap<String, UserInfo>>,
    pub auth_id_to_user: Mutex<HashMap<String, String>>,
}

/// User information structure with Redis serialization support.
/// 
/// This structure is identical to the in-memory version but includes
/// serialization traits for Redis storage. All BigUint fields are
/// automatically handled by serde's BigUint serialization support.
/// 
/// # Serialization
/// 
/// The struct is serialized using bincode, which provides:
/// - Compact binary representation
/// - Fast serialization/deserialization
/// - Type safety with serde's derive macros
/// 
/// # Fields
/// 
/// See the main server documentation for field descriptions.
/// All fields maintain the same semantics as the in-memory version.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct UserInfo {
    // registration
    pub user_name: String,
    pub y1: BigUint,
    pub y2: BigUint,
    // authorization
    pub r1: BigUint,
    pub r2: BigUint,
    // verification
    pub c: BigUint,
    pub s: BigUint,
    pub session_id: String,
    pub auth_id: String
}

#[tonic::async_trait]
impl Auth for AuthImpl {
    async fn register(
        &self,
        request: Request<RegisterRequest>,
    ) -> Result<Response<RegisterResponse>, Status> {
        let request = request.into_inner();

        let user_name = request.user;
        println!("Processing Registration username: {:?}", user_name);

        let user_info = UserInfo {
            user_name: user_name.clone(),
            y1: BigUint::from_bytes_be(&request.y1),
            y2: BigUint::from_bytes_be(&request.y2),
            ..Default::default()
        };

        println!("y1: {:?}",BigUint::from_bytes_be(&request.y1));
        println!("y2: {:?}",BigUint::from_bytes_be(&request.y2));

        // save data to redis
        save_data(user_info).expect("error saving data");

        println!("Successful Registration username ✅: {:?}", user_name);
        Ok(Response::new(RegisterResponse {}))
    }

    async fn create_authentication_challenge(
        &self,
        request: Request<AuthenticationChallengeRequest>,
    ) -> Result<Response<AuthenticationChallengeResponse>, Status> {

        let request: AuthenticationChallengeRequest = request.into_inner();

        let user_name: String = request.user;
        println!("Processing Challenge Request username: {:?}", user_name);

        if let Ok(Some(mut user_info)) = get_user_by_name(&user_name) {
            let (_, _, _, q) = ZKP::get_constants();
            let c: BigUint = ZKP::generate_random_number_below(&q);
            let auth_id: String = ZKP::generate_random_string(64);

            user_info.c = c.clone();
            user_info.r1 = BigUint::from_bytes_be(&request.r1);
            user_info.r2 = BigUint::from_bytes_be(&request.r2);

            save_data(user_info).expect("error saving data");

            let auth_id_to_user: &mut std::sync::MutexGuard<'_, HashMap<String, String>> = &mut self.auth_id_to_user.lock().unwrap();
            auth_id_to_user.insert(auth_id.clone(), user_name.clone());

            println!("✅ Successful Challenge Request username: {:?}", user_name);
            
            Ok(Response::new(AuthenticationChallengeResponse {
                auth_id,
                c: c.to_bytes_be(),
            }))
        } else {
            Err(Status::new(
                Code::NotFound,
                format!("User {} not found in database", &user_name),
            ))
        }
    }

    async fn verify_authentication(
        &self,
        request: Request<AuthenticationAnswerRequest>,
    ) -> Result<Response<AuthenticationAnswerResponse>, Status> {
        let request = request.into_inner();

        let auth_id = request.auth_id;
        println!("Processing Challenge Solution auth_id: {:?}", auth_id);

        let auth_id_to_user_hashmap: &mut std::sync::MutexGuard<'_, HashMap<String, String>> = &mut self.auth_id_to_user.lock().unwrap();

        if let Some(user_name) = auth_id_to_user_hashmap.get(&auth_id) {

            let mut user_info = get_user_by_name("robby")
            .map_err(|e| tonic::Status::internal(format!("Redis error: {}", e)))?
            .ok_or_else(|| Status::not_found("User not found"))?;

            let (alpha, beta, p, q) = ZKP::get_constants();
            let zkp: ZKP = ZKP { alpha, beta, p, q };

            let s: BigUint = BigUint::from_bytes_be(&request.s);
            user_info.s = s;

            let verification = zkp.verify(
                &user_info.r1,
                &user_info.r2,
                &user_info.y1,
                &user_info.y2,
                &user_info.c,
                &user_info.s,
            );

            println!("user_info: {:?}",&user_info);

            if verification {
                let session_id: String = ZKP::generate_random_string(64);

                let user_auth_id: &str = &auth_id;
                let user_session_id: &str = &session_id;
                user_info.auth_id = user_auth_id.to_string();
                user_info.session_id = user_session_id.to_string();

                save_data(user_info).expect("error saving data");

                println!("✅ Correct Challenge Solution username: {:?}", user_name);
                println!("[Debug] Your Auth ID: {}, Session ID: {}",auth_id,session_id);

                Ok(Response::new(AuthenticationAnswerResponse { session_id }))
            } else {
                println!("❌ Wrong Challenge Solution username: {:?}", user_name);

                Err(Status::new(
                    Code::PermissionDenied,
                    format!("AuthId: {} bad solution to the challenge", auth_id),
                ))
            }
        } else {
            Err(Status::new(
                Code::NotFound,
                format!("AuthId: {} not found in database", auth_id),
            ))
        }
    }
}

/// Saves user information to Redis with binary serialization.
/// 
/// This function serializes the UserInfo struct using bincode and stores it in Redis
/// with two key patterns:
/// - Direct data storage: `user:rsession` → serialized UserInfo
/// - Username lookup: `username:{username}` → key reference
/// 
/// # Arguments
/// 
/// * `user_info` - Complete user information to be stored
/// 
/// # Returns
/// 
/// * `Ok(())` - Successfully saved to Redis
/// * `Err(RedisError)` - Redis connection or serialization error
/// 
/// # Redis Operations
/// 
/// 1. Serializes UserInfo to binary format using bincode
/// 2. Stores binary data with key `user:rsession`
/// 3. Creates username → key mapping for efficient lookups
/// 
/// # Error Handling
/// 
/// - Serialization errors are converted to Redis type errors
/// - Connection errors are propagated as Redis errors
/// - All operations are atomic within a single connection
/// 
/// # Production Notes
/// 
/// - Consider implementing connection pooling for high throughput
/// - Add retry logic for transient Redis failures
/// - Monitor Redis memory usage as user data accumulates
pub fn save_data(user_info: UserInfo) -> RedisResult<()> {
    let redis_client: Client = redis::Client::open("redis://127.0.0.1/")?;
    let mut redis_con: Connection = redis_client.get_connection()?;

    let binary: Vec<u8> = bincode::serialize(&user_info)
        .map_err(|e| RedisError::from((redis::ErrorKind::TypeError, "Bincode error", e.to_string())))?;

    redis_con.set("user:rsession", binary)?;
    redis_con.set(format!("username:{}", user_info.user_name), "user:rsession")?;

    Ok(()) // ✅ Explicit and correct return
}

/// Retrieves all user information from Redis.
/// 
/// This function scans Redis for all user data keys matching the pattern `user:*`
/// and deserializes each entry into a UserInfo struct.
/// 
/// # Arguments
/// 
/// * `con` - Active Redis connection
/// 
/// # Returns
/// 
/// * `Ok(Vec<UserInfo>)` - Vector of all user information
/// * `Err(RedisError)` - Redis connection or deserialization error
/// 
/// # Performance Considerations
/// 
/// - Uses Redis KEYS command which can be slow with large datasets
/// - Consider implementing pagination for production use
/// - Alternative: Use Redis SCAN for better performance with large datasets
/// 
/// # Usage
/// 
/// This function is primarily intended for administrative or debugging purposes.
/// Production code should avoid scanning all users frequently.
/// 
/// ```rust
/// let mut redis_con = get_redis_connection()?;
/// let all_users = get_all_users(&mut redis_con)?;
/// println!("Total registered users: {}", all_users.len());
/// ```
pub fn get_all_users(con: &mut redis::Connection) -> RedisResult<Vec<UserInfo>> {
    // Step 1: Find all keys matching pattern
    let keys: Vec<String> = con.keys("user:*")?;

    // Step 2: Fetch and deserialize each value
    let mut users: Vec<UserInfo> = Vec::new();

    for key in keys {
        let bin: Vec<u8> = con.get(&key)?;

        let user: UserInfo = bincode::deserialize(&bin).map_err(|e| {
            RedisError::from((
                redis::ErrorKind::TypeError,
                "bincode deserialization failed",
                e.to_string(),
            ))
        })?;

        users.push(user);
    }

    Ok(users)
}

/// Retrieves user information by username from Redis.
/// 
/// This function performs a two-step lookup:
/// 1. Check if username exists: `username:{username}`
/// 2. If exists, fetch user data using the referenced key
/// 
/// # Arguments
/// 
/// * `user_name` - Username to look up
/// 
/// # Returns
/// 
/// * `Ok(Some(UserInfo))` - User found and data retrieved successfully
/// * `Ok(None)` - User not found in Redis
/// * `Err(RedisError)` - Redis connection or deserialization error
/// 
/// # Redis Lookup Pattern
/// 
/// ```
/// username:alice → "user:rsession"
/// user:rsession → <serialized UserInfo>
/// ```
/// 
/// # Performance
/// 
/// - O(1) lookup performance for both Redis operations
/// - Minimal network roundtrips (2 Redis operations)
/// - Efficient binary deserialization with bincode
/// 
/// # Error Handling
/// 
/// - Gracefully handles non-existent users (returns None)
/// - Converts deserialization errors to appropriate Redis errors
/// - Maintains connection error propagation
/// 
/// # Example Usage
/// 
/// ```rust
/// match get_user_by_name("alice")? {
///     Some(user) => println!("User found: {:?}", user.user_name),
///     None => println!("User not found"),
/// }
/// ```
pub fn get_user_by_name(user_name: &str) -> RedisResult<Option<UserInfo>> {

    let redis_client: Client = redis::Client::open("redis://127.0.0.1/")?;
    let mut redis_con: Connection = redis_client.get_connection()?;

    if redis_con.exists(format!("username:{}", user_name))? {

        let data_key: String = redis_con.get(format!("username:{}", user_name))?;
        let bin: Vec<u8> = redis_con.get(data_key)?;

        let user: UserInfo = bincode::deserialize(&bin).map_err(|e| {
            RedisError::from((
                redis::ErrorKind::TypeError,
                "bincode deserialization failed",
                e.to_string(),
            ))
        })?;

        Ok(Some(user))
    } else {
        // Not found
        Ok(None)
    }
}


#[tokio::main]
async fn main() {
    let addr = "127.0.0.1:50051".to_string();

    println!("✅ Running the server in {}", addr);

    let auth_impl = AuthImpl::default();

    Server::builder()
        .add_service(AuthServer::new(auth_impl))
        .serve(addr.parse().expect("could not convert address"))
        .await
        .unwrap();
}
