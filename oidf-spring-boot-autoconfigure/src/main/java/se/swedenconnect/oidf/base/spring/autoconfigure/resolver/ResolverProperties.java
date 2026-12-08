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
package se.swedenconnect.oidf.base.spring.autoconfigure.resolver;

import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidf.base.spring.autoconfigure.OidfConfigurationProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.ValidatableProperties;
import se.swedenconnect.oidf.base.spring.autoconfigure.trust.TrustedEntityProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * The federation resolvers that the application uses, under {@code oidf.resolver}.
 *
 * @author Martin Lindström
 */
@SuppressWarnings("unused")
public class ResolverProperties implements ValidatableProperties {

  /** The property that holds these settings. */
  public static final String PROPERTY = OidfConfigurationProperties.PREFIX + ".resolver";

  /**
   * The federation resolvers.
   */
  private @NonNull List<Resolver> resolvers = new ArrayList<>();

  /**
   * Whether the keys of the resolvers are obtained when the application starts, instead of at their first response.
   */
  private boolean loadKeysAtStartup = true;

  /**
   * Whether the application fails to start when the keys of a resolver cannot be obtained at startup. Otherwise the
   * failure is logged, and the keys are obtained again at the first response.
   */
  private boolean failOnStartupError = false;

  /**
   * Checks the settings: each resolver has a valid entity identifier, valid keys if any are given, and names of
   * trust contexts that are not blank.
   *
   * @param property the full property that holds these settings, {@value #PROPERTY}
   * @throws IllegalArgumentException if the settings are not valid
   */
  @Override
  public void validate(final @NonNull String property) throws IllegalArgumentException {
    for (int i = 0; i < this.resolvers.size(); i++) {
      this.resolvers.get(i).validate("%s.resolvers[%d]".formatted(property, i));
    }
  }

  /**
   * Gets the federation resolvers.
   *
   * @return the resolvers
   */
  public @NonNull List<Resolver> getResolvers() {
    return this.resolvers;
  }

  /**
   * Sets the federation resolvers.
   *
   * @param resolvers the resolvers
   */
  public void setResolvers(final @NonNull List<Resolver> resolvers) {
    this.resolvers = resolvers;
  }

  /**
   * Tells whether the keys of the resolvers are obtained at startup.
   *
   * @return whether the keys are obtained at startup
   */
  public boolean isLoadKeysAtStartup() {
    return this.loadKeysAtStartup;
  }

  /**
   * Sets whether the keys of the resolvers are obtained at startup.
   *
   * @param loadKeysAtStartup whether the keys are obtained at startup
   */
  public void setLoadKeysAtStartup(final boolean loadKeysAtStartup) {
    this.loadKeysAtStartup = loadKeysAtStartup;
  }

  /**
   * Tells whether the application fails to start when the keys of a resolver cannot be obtained.
   *
   * @return whether the startup fails
   */
  public boolean isFailOnStartupError() {
    return this.failOnStartupError;
  }

  /**
   * Sets whether the application fails to start when the keys of a resolver cannot be obtained.
   *
   * @param failOnStartupError whether the startup fails
   */
  public void setFailOnStartupError(final boolean failOnStartupError) {
    this.failOnStartupError = failOnStartupError;
  }

  /**
   * A federation resolver. Its keys are given as for a trusted entity. Without keys, they are found through the trust
   * chains of the resolver in each of its trust contexts, unless it is a trusted entity of the context.
   */
  public static class Resolver extends TrustedEntityProperties {

    /**
     * The names of the trust contexts that the resolver is used in.
     */
    private @NonNull List<String> trustContexts = new ArrayList<>();

    /**
     * Tells whether keys must be given. A resolver's keys may instead be found through its trust chains.
     *
     * @return {@code false}
     */
    @Override
    protected boolean isKeysRequired() {
      return false;
    }

    /**
     * Checks the settings: those of a trusted entity, without required keys, and names of trust contexts that are not
     * blank.
     *
     * @param property the full property that holds the resolver
     * @throws IllegalArgumentException if the settings are not valid
     */
    @Override
    public void validate(final @NonNull String property) throws IllegalArgumentException {
      super.validate(property);
      for (int j = 0; j < this.trustContexts.size(); j++) {
        if (this.trustContexts.get(j) == null || this.trustContexts.get(j).isBlank()) {
          throw new IllegalArgumentException("%s.trust-contexts[%d] must not be blank".formatted(property, j));
        }
      }
    }

    /**
     * Gets the names of the trust contexts that the resolver is used in.
     *
     * @return the names
     */
    public @NonNull List<String> getTrustContexts() {
      return this.trustContexts;
    }

    /**
     * Sets the names of the trust contexts that the resolver is used in.
     *
     * @param trustContexts the names
     */
    public void setTrustContexts(final @NonNull List<String> trustContexts) {
      this.trustContexts = trustContexts;
    }
  }

}
