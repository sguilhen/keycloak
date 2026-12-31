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
import org.keycloak.models.RoleModel;
import org.keycloak.models.utils.KeycloakModelUtils;

/**
 * Updates a role reference a in mapper config, when a role name changes.
 *
 * @author <a href="mailto:daniel.fesenmeyer@bosch.io">Daniel Fesenmeyer</a>
 */
public class RoleConfigPropertyByRoleNameSynchronizer implements ConfigSynchronizer<RoleModel.RoleNameChangeEvent> {

    public static final RoleConfigPropertyByRoleNameSynchronizer INSTANCE =
            new RoleConfigPropertyByRoleNameSynchronizer();

    private RoleConfigPropertyByRoleNameSynchronizer() {
        // noop
    }

    @Override
    public Class<RoleModel.RoleNameChangeEvent> getEventClass() {
        return RoleModel.RoleNameChangeEvent.class;
    }

    @Override
    public void handleEvent(RoleModel.RoleNameChangeEvent event) {
        if (event.getPreviousName() == null || event.getNewName() == null
                || event.getPreviousName().equals(event.getNewName())) {
            LOG.debugf("Ignoring role name change event without an actual change of the role name (previous: '%s', new: '%s').",
                    event.getPreviousName(), event.getNewName());
            return;
        }

        RoleReferenceResolver resolver = new RoleReferenceResolver(event.getRealm());
        ClientModel roleClient = event.getClientId() == null ? null : resolver.getClient(event.getClientId());

        // first find all mappers that have a role config property that maps exactly to the changed path.
        String currentRoleValue = KeycloakModelUtils.buildRoleQualifier(event.getClientId(), event.getPreviousName());
        String newRoleValue = KeycloakModelUtils.buildRoleQualifier(event.getClientId(), event.getNewName());
        event.getKeycloakSession().identityProviders().getMappersStream(Map.of(ConfigConstants.ROLE, currentRoleValue), null, null)
                // the search treats a trailing '*' as a wildcard, so make sure the match is exact
                .filter(idpMapper -> currentRoleValue.equals(idpMapper.getConfig().get(ConfigConstants.ROLE)))
                // client IDs and role names can both contain dots, so the same string can refer to the role of another
                // client (e.g. role 'sub.admin' of client 'my' and role 'admin' of client 'my.sub'). Such a mapper does
                // not refer to the renamed role.
                .filter(idpMapper -> RoleReferenceResolver.isSameClient(roleClient, resolver.resolveOwningClient(currentRoleValue)))
                .forEach(idpMapper -> {
                    // the new reference must resolve to the renamed role, otherwise the mapper would silently grant
                    // the role of another client
                    if (!RoleReferenceResolver.isSameClient(roleClient, resolver.resolveOwningClient(newRoleValue))) {
                        LOG.warnf("Rejecting the change of the role name from '%s' to '%s' in realm '%s': the role reference of mapper '%s' of IDP '%s' would resolve to the role of another client or realm.",
                                currentRoleValue, newRoleValue, event.getRealm().getName(),
                                idpMapper.getName(), idpMapper.getIdentityProviderAlias());
                        throw new ModelValidationException(
                                "The role name cannot be changed, as it would make an identity provider mapper role reference ambiguous with a role of another client.");
                    }
                    idpMapper.getConfig().put(ConfigConstants.ROLE, newRoleValue);
                    logEventProcessed(ConfigConstants.ROLE, currentRoleValue, newRoleValue, event.getRealm().getName(),
                            idpMapper.getName(), idpMapper.getIdentityProviderAlias());
                    event.getKeycloakSession().identityProviders().updateMapper(idpMapper);
                });

    }
}
