/*
 * Copyright 2022 Red Hat, Inc. and/or its affiliates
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

import java.util.Map;

import org.keycloak.broker.provider.ConfigConstants;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ModelValidationException;
import org.keycloak.models.RealmModel;

import static org.keycloak.models.utils.KeycloakModelUtils.CLIENT_ROLE_SEPARATOR;
import static org.keycloak.models.utils.KeycloakModelUtils.MAX_CLIENT_LOOKUPS_DURING_ROLE_RESOLVE;

/**
 * Updates a role reference in a mapper config, when a client ID changes.
 *
 * @author <a href="mailto:daniel.fesenmeyer@bosch.io">Daniel Fesenmeyer</a>
 */
public class RoleConfigPropertyByClientIdSynchronizer implements ConfigSynchronizer<ClientModel.ClientIdChangeEvent> {

    public static final RoleConfigPropertyByClientIdSynchronizer INSTANCE =
            new RoleConfigPropertyByClientIdSynchronizer();

    private RoleConfigPropertyByClientIdSynchronizer() {
        // noop
    }

    @Override
    public Class<ClientModel.ClientIdChangeEvent> getEventClass() {
        return ClientModel.ClientIdChangeEvent.class;
    }

    @Override
    public void handleEvent(ClientModel.ClientIdChangeEvent event) {
        String previousClientId = event.getPreviousClientId();
        String newClientId = event.getNewClientId();

        // never rewrite references if the client ID did not actually change to a new value
        if (previousClientId == null || newClientId == null || previousClientId.equals(newClientId)) {
            LOG.debugf("Ignoring client ID change event without an actual change of the client ID (previous: '%s', new: '%s').",
                    previousClientId, newClientId);
            return;
        }

        ClientModel updatedClient = event.getUpdatedClient();
        RealmModel realm = updatedClient.getRealm();
        String previousPrefix = previousClientId + CLIENT_ROLE_SEPARATOR;
        RoleReferenceResolver resolver = new RoleReferenceResolver(realm);

        // find all mappers that have a role config property that maps to a role associated with the changed client.
        // The query only pre-selects candidates (it is a prefix search), the exact match is verified for each candidate.
        event.getKeycloakSession().identityProviders().getMappersStream(Map.of(ConfigConstants.ROLE, previousPrefix + "*"), null, null)
                .forEach(idpMapper -> {
                    String currentRoleValue = idpMapper.getConfig().get(ConfigConstants.ROLE);
                    if (!isRoleOfChangedClient(resolver, updatedClient, currentRoleValue, previousPrefix)) {
                        return;
                    }
                    // keep the complete role name, as it may contain dots itself
                    String newRoleValue = newClientId + CLIENT_ROLE_SEPARATOR + currentRoleValue.substring(previousPrefix.length());
                    // the new reference must resolve to the role of the renamed client, otherwise the mapper would
                    // silently grant the role of another client
                    if (!RoleReferenceResolver.isSameClient(updatedClient, resolver.resolveOwningClient(newRoleValue))) {
                        LOG.warnf("Rejecting the change of the client ID from '%s' to '%s' in realm '%s': the role reference '%s' of mapper '%s' of IDP '%s' would resolve to the role of another client.",
                                previousClientId, newClientId, realm.getName(), currentRoleValue,
                                idpMapper.getName(), idpMapper.getIdentityProviderAlias());
                        throw new ModelValidationException(
                                "The client ID cannot be changed, as it would make an identity provider mapper role reference ambiguous with a role of another client.");
                    }
                    idpMapper.getConfig().put(ConfigConstants.ROLE, newRoleValue);
                    logEventProcessed(ConfigConstants.ROLE, currentRoleValue, newRoleValue, realm.getName(),
                            idpMapper.getName(), idpMapper.getIdentityProviderAlias());
                    event.getKeycloakSession().identityProviders().updateMapper(idpMapper);
                });
    }

    /**
     * Checks that the role reference really points to a role of the changed client. Client IDs and role names can
     * contain the separator, so a reference like {@code my.client.admin} starting with the previous client ID
     * {@code my} may belong to another existing client with the ID {@code my.client}.
     */
    private static boolean isRoleOfChangedClient(RoleReferenceResolver resolver, ClientModel changedClient, String roleValue,
            String previousPrefix) {
        if (roleValue == null || !roleValue.startsWith(previousPrefix)) {
            return false;
        }

        int lookups = 0;
        int separatorIndex = roleValue.indexOf(CLIENT_ROLE_SEPARATOR, previousPrefix.length());
        while (separatorIndex >= 0) {
            if (++lookups > MAX_CLIENT_LOOKUPS_DURING_ROLE_RESOLVE) {
                // cannot be verified, so do not touch the mapper
                return false;
            }
            ClientModel otherClient = resolver.getClient(roleValue.substring(0, separatorIndex));
            if (otherClient != null && !otherClient.getId().equals(changedClient.getId())) {
                return false;
            }
            separatorIndex = roleValue.indexOf(CLIENT_ROLE_SEPARATOR, separatorIndex + 1);
        }
        return true;
    }
}
