#!/usr/bin/env python3
"""
Simple test to verify the reconstruction error scoring module works correctly.
"""

import sys
from pathlib import Path

# Add parent directory to path so we can import the ml app
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from ml.app.scoring import get_scorer
from ml.app.features import features_from_request


def test_scorer_loads():
    """Test that the scorer loads the autoencoder model."""
    scorer = get_scorer()
    assert scorer.load(), "Failed to load autoencoder model"
    print("✓ Scorer loaded successfully")


def test_reconstruction_error():
    """Test reconstruction error calculation."""
    scorer = get_scorer()

    # Create a simple test feature vector (all zeros)
    test_features = [0.0] * 11  # 11 features (7 original + 4 n-gram)

    error = scorer.calculate_reconstruction_error(test_features)
    assert isinstance(error, float), "Reconstruction error should be a float"
    assert error >= 0.0, "Reconstruction error should be non-negative"
    print(f"✓ Reconstruction error calculated: {error:.6f}")
    return error


def test_normalization(error: float):
    """Test error normalization to [0, 1] range."""
    scorer = get_scorer()
    normalized = scorer.normalize_error(error)

    assert isinstance(normalized, float), "Normalized score should be a float"
    assert 0.0 <= normalized <= 1.0, f"Normalized score should be in [0, 1], got {normalized}"
    print(f"✓ Normalized score: {normalized:.4f}")
    return normalized


def test_full_scoring():
    """Test the full scoring pipeline."""
    scorer = get_scorer()

    # Test with zero features
    test_features = [0.0] * 11
    result = scorer.score(test_features)

    assert "reconstruction_error" in result
    assert "normalized_score" in result
    assert "threshold" in result
    assert "model_version" in result

    assert result["normalized_score"] >= 0.0
    assert result["normalized_score"] <= 1.0

    print(f"✓ Full scoring result:")
    print(f"  - Reconstruction error: {result['reconstruction_error']:.6f}")
    print(f"  - Normalized score: {result['normalized_score']:.4f}")
    print(f"  - Threshold: {result['threshold']:.6f}")
    print(f"  - Model version: {result['model_version']}")


def test_feature_extraction():
    """Test feature extraction from request data."""
    # Test with a simple GET request
    features = features_from_request(
        method="GET",
        path="/api/users",
        raw_query="page=1&limit=10",
        body=None
    )

    feature_vec = features.to_vector()
    assert len(feature_vec) == 11, f"Feature vector should have 11 elements, got {len(feature_vec)}"
    assert all(isinstance(f, float) for f in feature_vec), "All features should be floats"

    print(f"✓ Extracted features from GET request:")
    print(f"  - Length: {features.length}")
    print(f"  - Entropy: {features.entropy:.4f}")
    print(f"  - Token count: {features.token_count}")
    print(f"  - Special ratio: {features.special_ratio:.4f}")
    print(f"  - Feature vector length: {len(feature_vec)}")


def test_post_request_scoring():
    """Test scoring a POST request with a body."""
    # Test with a POST request containing a potential attack payload
    features = features_from_request(
        method="POST",
        path="/login",
        raw_query="",
        body="username=admin&password=test"
    )

    scorer = get_scorer()
    feature_vec = features.to_vector()
    result = scorer.score(feature_vec)

    print(f"✓ Scored POST request:")
    print(f"  - Reconstruction error: {result['reconstruction_error']:.6f}")
    print(f"  - Normalized score: {result['normalized_score']:.4f}")
    print(f"  - Is anomaly: {result['normalized_score'] > 0.5}")


def test_malicious_request_scoring():
    """Test scoring a request that looks like an SQL injection."""
    # Typical SQLi payload pattern
    features = features_from_request(
        method="GET",
        path="/search",
        raw_query="q=1' OR '1'='1",
        body=None
    )

    scorer = get_scorer()
    feature_vec = features.to_vector()
    result = scorer.score(feature_vec)

    print(f"✓ Scored SQLi-like request:")
    print(f"  - Reconstruction error: {result['reconstruction_error']:.6f}")
    print(f"  - Normalized score: {result['normalized_score']:.4f}")
    print(f"  - Is anomaly: {result['normalized_score'] > 0.5}")


def main():
    """Run all tests."""
    print("\n" + "="*60)
    print("Testing Reconstruction Error Scoring Module")
    print("="*60 + "\n")

    try:
        test_scorer_loads()
        print()

        error = test_reconstruction_error()
        print()

        test_normalization(error)
        print()

        test_full_scoring()
        print()

        test_feature_extraction()
        print()

        test_post_request_scoring()
        print()

        test_malicious_request_scoring()
        print()

        print("="*60)
        print("✓ All tests passed!")
        print("="*60 + "\n")
        return 0

    except AssertionError as e:
        print(f"\n✗ Test failed: {e}")
        return 1
    except Exception as e:
        print(f"\n✗ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
