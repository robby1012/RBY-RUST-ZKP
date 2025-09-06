# Contributing to ZKP Chaum-Pedersen Authentication

Thank you for your interest in contributing to this zero-knowledge proof authentication project! This document provides guidelines and information for contributors.

## 🎯 Project Overview

This project implements the Chaum-Pedersen zero-knowledge proof protocol in Rust, providing cryptographically secure authentication without revealing user secrets. We welcome contributions that improve security, performance, documentation, or add new features.

## 🚀 Getting Started

### Prerequisites

- **Rust** (1.70 or later): [Install Rust](https://rustup.rs/)
- **Protocol Buffers**: Required for gRPC code generation
- **Git**: Version control system
- **Redis** (optional): For Redis-backed server testing

### Development Setup

1. **Fork and clone the repository**:
   ```bash
   git clone https://github.com/your-username/RBY-RUST-ZKP.git
   cd RBY-RUST-ZKP
   ```

2. **Install dependencies**:
   ```bash
   # Install Protocol Buffers compiler
   # macOS
   brew install protobuf
   
   # Ubuntu/Debian
   sudo apt install protobuf-compiler
   ```

3. **Build the project**:
   ```bash
   cargo build
   ```

4. **Run tests**:
   ```bash
   cargo test
   ```

5. **Set up pre-commit hooks** (recommended):
   ```bash
   # Install rustfmt and clippy
   rustup component add rustfmt clippy
   
   # Create git hook
   echo "#!/bin/sh
   cargo fmt --all -- --check
   cargo clippy -- -D warnings
   cargo test" > .git/hooks/pre-commit
   chmod +x .git/hooks/pre-commit
   ```

## 🛠 Development Workflow

### Branch Strategy

- `main`: Stable release branch
- `develop`: Integration branch for new features
- `feature/*`: Individual feature branches
- `bugfix/*`: Bug fix branches
- `hotfix/*`: Critical fixes for production

### Making Changes

1. **Create a feature branch**:
   ```bash
   git checkout -b feature/your-feature-name
   ```

2. **Make your changes**:
   - Write clean, documented code
   - Add tests for new functionality
   - Update documentation as needed

3. **Test your changes**:
   ```bash
   # Run all tests
   cargo test
   
   # Check formatting
   cargo fmt --all -- --check
   
   # Run linter
   cargo clippy -- -D warnings
   
   # Test all binaries
   cargo build --release
   ```

4. **Commit your changes**:
   ```bash
   git add .
   git commit -m "feat: add your feature description"
   ```

5. **Push and create a pull request**:
   ```bash
   git push origin feature/your-feature-name
   ```

### Commit Message Convention

We follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat:` New features
- `fix:` Bug fixes
- `docs:` Documentation changes
- `style:` Code style changes (formatting, etc.)
- `refactor:` Code refactoring
- `test:` Test additions or modifications
- `chore:` Maintenance tasks

Examples:
- `feat: add batch verification support`
- `fix: resolve memory leak in server cleanup`
- `docs: update API documentation for ZKP struct`
- `test: add integration tests for Redis server`

## 📝 Code Style Guidelines

### Rust Code Style

- **Follow Rust standard formatting**: Use `cargo fmt`
- **Use meaningful names**: Variables, functions, and types should be descriptive
- **Write comprehensive documentation**: All public APIs must have rustdoc comments
- **Handle errors properly**: Use `Result` types and meaningful error messages
- **Prefer safe code**: Avoid `unsafe` unless absolutely necessary

### Documentation Standards

```rust
/// Brief description of the function.
/// 
/// Longer description explaining the purpose, algorithm, and any important
/// mathematical or cryptographic details.
/// 
/// # Arguments
/// 
/// * `param1` - Description of the first parameter
/// * `param2` - Description of the second parameter
/// 
/// # Returns
/// 
/// Description of the return value and its meaning.
/// 
/// # Example
/// 
/// ```rust
/// use zkp_chaum_pedersen::ZKP;
/// let result = function_example();
/// assert_eq!(result, expected_value);
/// ```
/// 
/// # Security Notes
/// 
/// Any security-relevant information about the function.
pub fn example_function(param1: Type1, param2: Type2) -> ReturnType {
    // Implementation
}
```

### Testing Standards

- **Write unit tests** for all public functions
- **Include integration tests** for complete workflows
- **Test error conditions** and edge cases
- **Use descriptive test names** that explain what is being tested

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zkp_verification_with_valid_proof() {
        // Arrange
        let zkp = setup_zkp();
        let (secret, commitment) = generate_test_data();
        
        // Act
        let result = zkp.verify(&commitment);
        
        // Assert
        assert!(result.is_ok());
    }

    #[test]
    fn test_zkp_verification_rejects_invalid_proof() {
        // Test negative cases
    }
}
```

## 🔒 Security Guidelines

### Cryptographic Code

- **Use established libraries**: Prefer well-audited cryptographic libraries
- **Constant-time operations**: Use constant-time functions for sensitive operations
- **Secure random generation**: Always use cryptographically secure randomness
- **Input validation**: Validate all inputs, especially from network sources
- **Error handling**: Don't leak information through error messages

### Security Review Process

- All cryptographic changes require security review
- Mathematical correctness must be verified
- Consider side-channel attack vectors
- Document security assumptions and limitations

## 🧪 Testing Guidelines

### Test Categories

1. **Unit Tests**: Test individual functions in isolation
2. **Integration Tests**: Test complete protocol flows
3. **Cryptographic Tests**: Validate against known test vectors
4. **Performance Tests**: Ensure acceptable performance characteristics
5. **Security Tests**: Test against known attack vectors

### Running Tests

```bash
# All tests
cargo test

# Specific test
cargo test test_name

# Tests with output
cargo test -- --nocapture

# Release mode tests
cargo test --release
```

### Test Data

- Use RFC test vectors where available
- Generate deterministic test data for repeatability
- Include both positive and negative test cases
- Test boundary conditions and edge cases

## 📚 Documentation Guidelines

### Types of Documentation

1. **API Documentation**: Rustdoc for all public APIs
2. **Protocol Documentation**: Mathematical and cryptographic explanations
3. **Usage Examples**: Practical implementation examples
4. **Security Analysis**: Security properties and limitations

### Documentation Standards

- **Be clear and concise**: Explain complex concepts simply
- **Include examples**: Provide working code examples
- **Mathematical notation**: Use consistent mathematical notation
- **Security implications**: Always explain security considerations

## 🐛 Bug Reports

### Before Submitting

1. Search existing issues to avoid duplicates
2. Test with the latest version
3. Gather relevant information about your environment

### Bug Report Template

```markdown
## Bug Description
Brief description of the issue.

## Steps to Reproduce
1. Step one
2. Step two
3. Step three

## Expected Behavior
What should happen.

## Actual Behavior
What actually happened.

## Environment
- OS: [e.g., macOS 14.0]
- Rust version: [e.g., 1.70.0]
- Project version: [e.g., 1.0.0]

## Additional Context
Any other relevant information.
```

## 💡 Feature Requests

### Feature Request Template

```markdown
## Feature Description
Clear description of the proposed feature.

## Use Case
Explain why this feature would be useful.

## Proposed Implementation
If you have ideas about implementation.

## Alternatives Considered
Other approaches you've considered.

## Additional Context
Any other relevant information.
```

## 🎯 Areas for Contribution

### High Priority

- **Performance optimizations**: Improve cryptographic operation speed
- **Additional storage backends**: Support for different databases
- **Batch operations**: Support for batch verification
- **Security auditing**: Review and improve security measures

### Medium Priority

- **Mobile clients**: iOS/Android client libraries
- **Language bindings**: Python, JavaScript, Go bindings
- **Monitoring**: Metrics and observability features
- **Load balancing**: Multi-server deployment support

### Documentation

- **Tutorial content**: Step-by-step guides
- **Video tutorials**: Recorded explanations
- **Translation**: Documentation in other languages
- **Examples**: More usage examples and patterns

## 📋 Pull Request Process

### Before Submitting

1. **Test thoroughly**: All tests must pass
2. **Update documentation**: Keep docs in sync with code changes
3. **Follow conventions**: Code style and commit message conventions
4. **Small, focused PRs**: Easier to review and merge

### PR Template

```markdown
## Description
Brief description of changes.

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update

## Testing
Describe testing performed.

## Checklist
- [ ] Tests pass
- [ ] Code formatted (`cargo fmt`)
- [ ] Linting clean (`cargo clippy`)
- [ ] Documentation updated
- [ ] Changelog updated (if needed)
```

### Review Process

1. **Automated checks**: CI/CD pipeline runs tests and linting
2. **Code review**: Maintainer reviews code and design
3. **Security review**: For cryptographic changes
4. **Final approval**: Approved changes are merged

## 🏆 Recognition

Contributors will be recognized in:
- `CONTRIBUTORS.md` file
- Release notes for significant contributions
- GitHub repository contributors section

## 📞 Getting Help

- **GitHub Issues**: For bugs and feature requests
- **GitHub Discussions**: For questions and general discussion
- **Code Review**: Request review from maintainers

## 📄 License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for contributing to the ZKP Chaum-Pedersen Authentication project! Your contributions help make cryptographic authentication more accessible and secure.
