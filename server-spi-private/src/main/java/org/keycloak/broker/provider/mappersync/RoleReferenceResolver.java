/*
 * Copyright 2026 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.keycloak.broker.provider.mappersync;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

import static org.keycloak.models.utils.KeycloakModelUtils.CLIENT_ROLE_SEPARATOR;
import static org.keycloak.models.utils.KeycloakModelUtils.MAX_CLIENT_LOOKUPS_DURING_ROLE_RESOLVE;

/**
 * Determines which client a role reference like {@code clientId.roleName} belongs to, the same way the reference is
 * resolved when it is used: the longest prefix that is the ID of an existing client wins. As client IDs and role
 * names can both contain dots, a reference can be ambiguous, so a string comparison is not sufficient to tell whether
 * a mapper still points to the same role after a client ID or a role name changed.
 * <p>
 * Client lookups are memoized, including the ones that find no client (which are not cached by the realm cache), so
 * an instance is meant to be used for the handling of a single event only.
 */
final class RoleReferenceResolver {

    private final RealmModel realm;
    private final Map<String, Optional<ClientModel>> clientsByClientId = new HashMap<>();

    RoleReferenceResolver(RealmModel realm) {
        this.realm = realm;
    }

    ClientModel getClient(String clientId) {
        return clientsByClientId.computeIfAbsent(clientId, id -> Optional.ofNullable(realm.getClientByClientId(id)))
                .orElse(null);
    }

    /**
     * @return the client that the role reference resolves to, or {@code null} if it does not resolve to a client
     *         role (realm role, no matching client or too many dots to be resolved)
     */
    ClientModel resolveOwningClient(String roleValue) {
        int lookups = 0;
        int separatorIndex = roleValue.lastIndexOf(CLIENT_ROLE_SEPARATOR);
        while (separatorIndex >= 0 && lookups < MAX_CLIENT_LOOKUPS_DURING_ROLE_RESOLVE) {
            lookups++;
            ClientModel client = getClient(roleValue.substring(0, separatorIndex));
            if (client != null) {
                return client;
            }
            separatorIndex = roleValue.lastIndexOf(CLIENT_ROLE_SEPARATOR, separatorIndex - 1);
        }
        return null;
    }

    static boolean isSameClient(ClientModel first, ClientModel second) {
        if (first == null || second == null) {
            return first == second;
        }
        return first.getId().equals(second.getId());
    }
}
