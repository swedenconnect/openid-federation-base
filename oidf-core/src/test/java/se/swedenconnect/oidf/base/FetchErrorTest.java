/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.oidf.base;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FetchError} and {@link FederationFetchException}.
 *
 * @author Martin Lindström
 */
class FetchErrorTest {

  @Test
  void factories() {
    assertThat(FetchError.httpStatus(404, "Not found"))
        .isEqualTo(new FetchError(FetchError.Type.HTTP_STATUS, 404, null, "Not found"));
    assertThat(FetchError.timeout("t").type()).isEqualTo(FetchError.Type.TIMEOUT);
    assertThat(FetchError.connectionError("c").type()).isEqualTo(FetchError.Type.CONNECTION_ERROR);
    assertThat(FetchError.invalidResponse("i").type()).isEqualTo(FetchError.Type.INVALID_RESPONSE);
    assertThat(FetchError.timeout("t").httpStatus()).isNull();
  }

  @Test
  void httpStatusRequired() {
    assertThatThrownBy(() -> new FetchError(FetchError.Type.HTTP_STATUS, null, null, "x"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void toStringForLogging() {
    assertThat(FetchError.httpStatus(503, "Unavailable").toString()).isEqualTo("HTTP_STATUS (503): Unavailable");
    assertThat(FetchError.timeout("Read timed out").toString()).isEqualTo("TIMEOUT: Read timed out");
  }

  @Test
  void exceptionCarriesError() throws Exception {
    final FetchError error = FetchError.httpStatus(500, "Server error");
    final RuntimeException cause = new RuntimeException("cause");
    final FederationFetchException e = new FederationFetchException(error, cause);
    assertThat(e.getError()).isEqualTo(error);
    assertThat(e.getErrorCode()).isEqualTo(ErrorCodes.FETCH_HTTP_STATUS);
    assertThat(e.getMessage()).isEqualTo("HTTP_STATUS (500): Server error");
    assertThat(e.getCause()).isSameAs(cause);
    assertThat(e).isInstanceOf(FederationException.class);
    assertThat(new FederationFetchException(error).getCause()).isNull();

    final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (final ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(e);
    }
    try (final ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      final FederationFetchException read = (FederationFetchException) in.readObject();
      assertThat(read.getError()).isEqualTo(error);
      assertThat(read.getErrorCode()).isEqualTo(ErrorCodes.FETCH_HTTP_STATUS);
    }
  }

}
