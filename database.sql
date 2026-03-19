-- ====================================================================
-- MOVIBASE - FULL ENTERPRISE PRO SCHEMA (VERSIÓN FINAL CON TODAS LAS MEJORAS)
-- Multi-tenant SaaS para gestión de transporte (nivel arquitecto)
-- PostgreSQL 14+ con PostGIS y pg_partman (opcional)
-- ====================================================================

-- ====================================================================
-- EXTENSIONES
-- ====================================================================
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS pg_partman;  -- Para auto-partitioning (opcional, pero recomendado)

-- ====================================================================
-- ENUMS (todos los estados tipificados)
-- ====================================================================
CREATE TYPE general_status AS ENUM ('active','inactive','suspended');
CREATE TYPE shift_status AS ENUM ('active','completed','cancelled');
CREATE TYPE contract_type AS ENUM ('permanent','temporary','trial');
CREATE TYPE unit_status AS ENUM ('active','maintenance','out_of_service');

CREATE TYPE fuel_type AS ENUM ('gasoline','diesel','lp_gas','natural_gas','electric');
CREATE TYPE fuel_unit AS ENUM ('liters','kg','m3','kwh');

CREATE TYPE incident_type AS ENUM ('accident','mechanical_failure','delay','complaint');
CREATE TYPE incident_status AS ENUM ('open','review','closed');

CREATE TYPE maintenance_type AS ENUM ('preventive','corrective','predictive');

CREATE TYPE telematics_event_type AS ENUM (
    'overspeed','harsh_brake','harsh_acceleration','idle','out_of_route'
);

CREATE TYPE schedule_status AS ENUM ('planned', 'completed', 'cancelled');
CREATE TYPE subscription_status AS ENUM ('active', 'cancelled', 'expired', 'trial');
CREATE TYPE invoice_status AS ENUM ('pending', 'paid', 'failed', 'refunded');
CREATE TYPE geofence_event_type AS ENUM ('entry', 'exit');
CREATE TYPE stop_event_status AS ENUM ('on_time', 'delayed', 'skipped');

CREATE TYPE change_request_status AS ENUM ('pending', 'approved', 'rejected', 'cancelled');
CREATE TYPE gps_device_status AS ENUM ('active', 'inactive', 'lost', 'damaged');
CREATE TYPE gps_command_type AS ENUM (
    'engine_off','engine_on','door_lock','door_unlock',
    'buzzer_on','buzzer_off','reset'
);
CREATE TYPE gps_command_status AS ENUM ('pending', 'sent', 'acknowledged', 'failed', 'expired');

CREATE TYPE unit_type AS ENUM ('bus','minibus','truck','van','car','motorcycle','trailer','other');
CREATE TYPE notification_type AS ENUM (
    'alert','maintenance_due','document_expiry','system',
    'geofence','command_result','schedule_change','new_change_request'
);
CREATE TYPE notification_channel AS ENUM ('push','email','sms','in_app');
CREATE TYPE attachment_category AS ENUM ('document','photo','receipt','report','contract','invoice','other');
CREATE TYPE trip_status AS ENUM ('in_progress','completed','cancelled');
CREATE TYPE expense_category AS ENUM ('fuel','maintenance','insurance','toll','salary','rent','tax','other');
CREATE TYPE revenue_category AS ENUM ('ticket','contract','freight','rental','subsidy','other');
CREATE TYPE billing_period AS ENUM ('monthly','quarterly','annual');

-- ====================================================================
-- FUNCIÓN COMÚN PARA UPDATED_AT
-- ====================================================================
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
   NEW.updated_at = now();
   RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ====================================================================
-- FUNCIÓN PARA OBTENER BASE_ID DEL CONTEXTO (para RLS)
-- ====================================================================
CREATE OR REPLACE FUNCTION get_current_base_id()
RETURNS UUID AS $$
BEGIN
    RETURN current_setting('app.current_base_id')::UUID;
EXCEPTION
    WHEN OTHERS THEN RETURN NULL;
END;
$$ LANGUAGE plpgsql STABLE;

-- ====================================================================
-- TABLAS BASE (TENANTS)
-- ====================================================================
CREATE TABLE bases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    legal_name VARCHAR(250),
    tax_id VARCHAR(50),               -- RFC, NIT, CUIT según país
    country VARCHAR(3),               -- ISO 3166-1 alpha-3
    timezone VARCHAR(50) DEFAULT 'America/Mexico_City',
    currency VARCHAR(3) DEFAULT 'MXN', -- ISO 4217
    locale VARCHAR(10) DEFAULT 'es-MX',
    logo_url TEXT,
    address TEXT,
    city VARCHAR(100),
    state VARCHAR(100),
    zip_code VARCHAR(20),
    phone VARCHAR(30),
    email VARCHAR(150),
    website VARCHAR(250),
    active BOOLEAN DEFAULT TRUE,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_bases_updated
BEFORE UPDATE ON bases
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

COMMENT ON TABLE bases IS 'Empresas clientes (tenants)';

-- ====================================================================
-- USUARIOS Y ROLES
-- ====================================================================
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    phone VARCHAR(30),
    avatar_url TEXT,
    language VARCHAR(10) DEFAULT 'es',
    email_verified_at TIMESTAMP,
    last_login_at TIMESTAMP,
    active BOOLEAN DEFAULT TRUE,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_users_updated
BEFORE UPDATE ON users
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    created_at TIMESTAMP DEFAULT now()
);

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    module VARCHAR(100) NOT NULL,
    action VARCHAR(100) NOT NULL,
    UNIQUE(module, action)
);

CREATE TABLE role_permissions (
    role_id UUID REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_roles (
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- ====================================================================
-- SESIONES DE USUARIO (UNA SESIÓN ACTIVA A LA VEZ)
-- ====================================================================
CREATE TABLE user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash TEXT NOT NULL,
    ip_address INET,
    user_agent TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    started_at TIMESTAMP DEFAULT now(),
    expires_at TIMESTAMP NOT NULL,
    revoked_at TIMESTAMP,
    revoked_reason VARCHAR(50)  -- 'new_login', 'logout', 'admin', 'expired'
);

-- Índice único parcial: SOLO UNA sesión activa por usuario a nivel DB
CREATE UNIQUE INDEX idx_user_sessions_one_active ON user_sessions(user_id) WHERE is_active = TRUE;
CREATE INDEX idx_user_sessions_token ON user_sessions(session_token_hash) WHERE is_active = TRUE;
CREATE INDEX idx_user_sessions_expires ON user_sessions(expires_at) WHERE is_active = TRUE;

-- Función para revocar sesiones previas al crear una nueva
CREATE OR REPLACE FUNCTION revoke_previous_sessions()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE user_sessions
    SET is_active = FALSE,
        revoked_at = now(),
        revoked_reason = 'new_login'
    WHERE user_id = NEW.user_id
      AND id != NEW.id
      AND is_active = TRUE;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_revoke_previous_sessions
AFTER INSERT ON user_sessions
FOR EACH ROW EXECUTE FUNCTION revoke_previous_sessions();

-- ====================================================================
-- OPERADORES (CONDUCTORES) CON CAMPOS COMPLETOS
-- ====================================================================
CREATE TABLE operators (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    phone VARCHAR(20),
    email VARCHAR(150),
    license_number VARCHAR(50),
    license_expiry_date DATE,
    license_type VARCHAR(20),
    medical_cert_expiry DATE,
    contract_type contract_type,
    hire_date DATE,
    birth_date DATE,
    emergency_contact_name VARCHAR(150),
    emergency_contact_phone VARCHAR(20),
    address TEXT,
    photo_url TEXT,
    employee_code VARCHAR(50),
    notes TEXT,
    status general_status DEFAULT 'active',
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_operators_updated
BEFORE UPDATE ON operators
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_operators_base ON operators(base_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_operators_email ON operators(email) WHERE deleted_at IS NULL;
CREATE INDEX idx_operators_phone ON operators(phone) WHERE deleted_at IS NULL;
CREATE INDEX idx_operators_license_expiry ON operators(license_expiry_date) WHERE deleted_at IS NULL;
CREATE INDEX idx_operators_medical_expiry ON operators(medical_cert_expiry) WHERE deleted_at IS NULL;

-- Tabla de documentos de operadores
CREATE TABLE operator_documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    operator_id UUID NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    document_type VARCHAR(50) NOT NULL, -- 'license', 'medical', 'id', 'criminal_record', etc.
    document_number VARCHAR(100),
    issue_date DATE,
    expiry_date DATE,
    file_url TEXT,
    verified BOOLEAN DEFAULT FALSE,
    verified_by UUID REFERENCES users(id) ON DELETE SET NULL,
    verified_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_operator_documents_updated
BEFORE UPDATE ON operator_documents
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_op_docs_operator ON operator_documents(operator_id);
CREATE INDEX idx_op_docs_expiry ON operator_documents(expiry_date) WHERE expiry_date IS NOT NULL;

-- Tabla de certificaciones de operadores
CREATE TABLE operator_certifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    operator_id UUID NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    certification_name VARCHAR(100) NOT NULL,
    issued_by VARCHAR(150),
    issue_date DATE,
    expiry_date DATE,
    file_url TEXT,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_operator_certifications_updated
BEFORE UPDATE ON operator_certifications
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_op_certs_operator ON operator_certifications(operator_id);
CREATE INDEX idx_op_certs_expiry ON operator_certifications(expiry_date) WHERE expiry_date IS NOT NULL;

-- ====================================================================
-- RUTAS
-- ====================================================================
CREATE TABLE routes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    description TEXT,
    distance_km NUMERIC,               -- distancia total estimada
    estimated_duration INTERVAL,        -- duración estimada del recorrido
    color VARCHAR(7),                   -- color hex para el mapa (#FF5733)
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_routes_updated
BEFORE UPDATE ON routes
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ====================================================================
-- PARADAS (STOPS) CON POSTGIS
-- ====================================================================
CREATE TABLE stops (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    geom GEOGRAPHY(Point, 4326) NOT NULL,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_stops_geom ON stops USING GIST (geom);

-- ====================================================================
-- RELACIÓN RUTAS-PARADAS
-- ====================================================================
CREATE TABLE route_stops (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    route_id UUID REFERENCES routes(id) ON DELETE CASCADE,
    stop_id UUID REFERENCES stops(id) ON DELETE CASCADE,
    stop_order INTEGER NOT NULL,
    planned_time INTERVAL,
    UNIQUE(route_id, stop_order)
);

-- ====================================================================
-- PLANIFICACIÓN (SCHEDULES)
-- ====================================================================
CREATE TABLE schedules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    route_id UUID REFERENCES routes(id),
    unit_id UUID REFERENCES units(id),        -- units aún no creada, pero se creará después; se puede dejar así o crear con alter
    operator_id UUID REFERENCES operators(id),
    planned_start TIMESTAMP NOT NULL,
    planned_end TIMESTAMP NOT NULL,
    status schedule_status DEFAULT 'planned',
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    CHECK (planned_end > planned_start)
);

-- ====================================================================
-- DUEÑOS DE UNIDADES (PROPIETARIOS DE VEHÍCULOS)
-- ====================================================================
CREATE TABLE unit_owners (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,  -- login opcional
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    company_name VARCHAR(200),
    tax_id VARCHAR(50),          -- RFC, NIT, CUIT según país
    phone VARCHAR(20),
    email VARCHAR(150),
    address TEXT,
    status general_status DEFAULT 'active',
    notes TEXT,
    can_view_locations BOOLEAN DEFAULT TRUE,  -- permiso para ver ubicaciones de sus unidades
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_unit_owners_updated
BEFORE UPDATE ON unit_owners
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_unit_owners_base ON unit_owners(base_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_unit_owners_user ON unit_owners(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX idx_unit_owners_email ON unit_owners(email) WHERE deleted_at IS NULL;

COMMENT ON TABLE unit_owners IS 'Propietarios de vehículos que pueden poseer múltiples unidades';
COMMENT ON COLUMN unit_owners.can_view_locations IS 'Controla si el dueño puede ver las ubicaciones GPS de sus unidades';

-- ====================================================================
-- UNIDADES (VEHÍCULOS)
-- ====================================================================
CREATE TABLE units (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    owner_id UUID REFERENCES unit_owners(id) ON DELETE SET NULL,  -- dueño del vehículo
    route_id UUID REFERENCES routes(id) ON DELETE SET NULL,
    plates VARCHAR(20) UNIQUE NOT NULL,
    economic_number VARCHAR(30),       -- número económico interno
    unit_type unit_type DEFAULT 'bus',
    brand VARCHAR(80),
    model VARCHAR(80),
    year SMALLINT,
    vin VARCHAR(17),                   -- Vehicle Identification Number
    engine_number VARCHAR(50),
    color VARCHAR(30),
    seats SMALLINT,
    passenger_capacity SMALLINT,
    current_odometer NUMERIC DEFAULT 0, -- km acumulados
    photo_url TEXT,
    insurance_policy VARCHAR(100),
    insurance_expiry DATE,
    status unit_status DEFAULT 'active',
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_units_updated
BEFORE UPDATE ON units
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_units_owner ON units(owner_id) WHERE deleted_at IS NULL;

COMMENT ON COLUMN units.owner_id IS 'FK al propietario del vehículo; un dueño puede tener N unidades';

-- ====================================================================
-- TURNOS REALES (SHIFTS)
-- ====================================================================
CREATE TABLE shifts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    operator_id UUID REFERENCES operators(id),
    unit_id UUID REFERENCES units(id),
    date DATE NOT NULL,
    start_time TIMESTAMP,
    end_time TIMESTAMP,
    status shift_status DEFAULT 'active',
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_shifts_updated
BEFORE UPDATE ON shifts
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ====================================================================
-- EVENTOS DE PARADAS (LOGS)
-- ====================================================================
CREATE TABLE stop_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    shift_id UUID REFERENCES shifts(id) ON DELETE CASCADE,
    stop_id UUID REFERENCES stops(id) ON DELETE CASCADE,
    arrival_time TIMESTAMP,
    departure_time TIMESTAMP,
    status stop_event_status,
    created_at TIMESTAMP DEFAULT now()
);

-- ====================================================================
-- SOLICITUDES DE CAMBIO (WORKFLOW DUEÑO → ADMINISTRADOR)
-- ====================================================================
CREATE TABLE change_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    requested_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    owner_id UUID REFERENCES unit_owners(id) ON DELETE SET NULL,
    entity_table VARCHAR(100) NOT NULL,  -- 'units', 'operators', etc.
    entity_id UUID NOT NULL,
    changes JSONB NOT NULL,              -- [{"field": "first_name", "old": "Juan", "new": "Pedro"}]
    reason TEXT,
    status change_request_status DEFAULT 'pending',
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMP,
    review_notes TEXT,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now(),
    CONSTRAINT change_requests_changes_valid CHECK (jsonb_typeof(changes) = 'array')
);

CREATE TRIGGER trg_change_requests_updated
BEFORE UPDATE ON change_requests
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_change_requests_base_status ON change_requests(base_id, status, created_at DESC);
CREATE INDEX idx_change_requests_owner ON change_requests(owner_id) WHERE owner_id IS NOT NULL;
CREATE INDEX idx_change_requests_entity ON change_requests(entity_table, entity_id);

COMMENT ON TABLE change_requests IS 'Solicitudes de cambio de datos enviadas por dueños; el admin de ruta las aprueba o rechaza';
COMMENT ON COLUMN change_requests.changes IS 'Array JSON con cada campo a cambiar: [{"field":"...","old":"...","new":"..."}]';

-- ====================================================================
-- DISPOSITIVOS GPS (REGISTRO DE HARDWARE)
-- ====================================================================
CREATE TABLE gps_devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE SET NULL,
    serial_number VARCHAR(100) NOT NULL,
    lot_id VARCHAR(100),             -- lote de fabricación / compra
    imei VARCHAR(20),
    model VARCHAR(100),
    manufacturer VARCHAR(100),
    firmware_version VARCHAR(50),
    sim_iccid VARCHAR(25),           -- ID del chip SIM
    sim_phone VARCHAR(20),           -- número tel. del SIM
    protocol VARCHAR(50),            -- 'GT06', 'TK103', 'Teltonika', etc.
    install_date DATE,
    status gps_device_status DEFAULT 'active',
    last_heartbeat TIMESTAMP,
    supports_engine_cut BOOLEAN DEFAULT FALSE,
    supports_door_lock BOOLEAN DEFAULT FALSE,
    supports_buzzer BOOLEAN DEFAULT FALSE,
    notes TEXT,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_gps_devices_updated
BEFORE UPDATE ON gps_devices
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE UNIQUE INDEX idx_gps_devices_imei ON gps_devices(imei) WHERE imei IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX idx_gps_devices_serial ON gps_devices(serial_number, base_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_gps_devices_base ON gps_devices(base_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_gps_devices_unit ON gps_devices(unit_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_gps_devices_lot ON gps_devices(lot_id) WHERE lot_id IS NOT NULL AND deleted_at IS NULL;

COMMENT ON TABLE gps_devices IS 'Registro de dispositivos GPS físicos con IMEI, lote, SIM y capacidades';

-- ====================================================================
-- COMANDOS REMOTOS GPS (APAGAR MOTOR, BLOQUEAR, ETC.)
-- ====================================================================
CREATE TABLE gps_commands (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES gps_devices(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE SET NULL,
    command_type gps_command_type NOT NULL,
    payload JSONB,                    -- parámetros adicionales del comando
    status gps_command_status DEFAULT 'pending',
    requested_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sent_at TIMESTAMP,
    acknowledged_at TIMESTAMP,
    response_payload JSONB,           -- respuesta del dispositivo
    expires_at TIMESTAMP,             -- expira si no se envía a tiempo
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_gps_commands_updated
BEFORE UPDATE ON gps_commands
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_gps_commands_device_status ON gps_commands(device_id, status, created_at DESC);
CREATE INDEX idx_gps_commands_base ON gps_commands(base_id, created_at DESC);
CREATE INDEX idx_gps_commands_pending ON gps_commands(device_id) WHERE status = 'pending';

COMMENT ON TABLE gps_commands IS 'Comandos remotos enviados a dispositivos GPS (apagar motor, bloquear puertas, etc.)';

-- ====================================================================
-- LOCALIZACIONES GPS (PARTICIONADO)
-- ====================================================================
CREATE TABLE locations (
    id BIGSERIAL,
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE SET NULL,
    device_id UUID,  -- referencia lógica a gps_devices (sin FK por particionamiento)
    geom GEOGRAPHY(Point, 4326) NOT NULL,
    speed NUMERIC,
    heading NUMERIC,  -- rumbo en grados (0-360)
    odometer NUMERIC, -- km acumulados reportados por el dispositivo
    ignition BOOLEAN, -- estado de encendido del motor
    "timestamp" TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT now(),
    PRIMARY KEY (id, "timestamp")
) PARTITION BY RANGE ("timestamp");

-- Índices en la tabla padre (se heredan a las particiones)
CREATE INDEX idx_locations_unit_time ON locations(unit_id, "timestamp" DESC);
CREATE INDEX idx_locations_base_time ON locations(base_id, "timestamp" DESC);
CREATE INDEX idx_locations_geom ON locations USING GIST (geom);
CREATE INDEX idx_locations_base_unit_time ON locations(base_id, unit_id, "timestamp" DESC);
CREATE INDEX idx_locations_device_time ON locations(device_id, "timestamp" DESC) WHERE device_id IS NOT NULL;

-- ====================================================================
-- TABLA DE ÚLTIMAS LOCALIZACIONES (CACHE)
-- ====================================================================
CREATE TABLE latest_locations (
    unit_id UUID PRIMARY KEY REFERENCES units(id) ON DELETE CASCADE,
    device_id UUID REFERENCES gps_devices(id) ON DELETE SET NULL,
    geom GEOGRAPHY(Point, 4326) NOT NULL,
    speed NUMERIC,
    heading NUMERIC,
    "timestamp" TIMESTAMP NOT NULL,
    updated_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_latest_locations_geom ON latest_locations USING GIST (geom);

-- Trigger para mantener latest_locations actualizado
CREATE OR REPLACE FUNCTION update_latest_location()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO latest_locations (unit_id, device_id, geom, speed, heading, "timestamp", updated_at)
    VALUES (NEW.unit_id, NEW.device_id, NEW.geom, NEW.speed, NEW.heading, NEW."timestamp", now())
    ON CONFLICT (unit_id) 
    DO UPDATE SET 
        device_id = EXCLUDED.device_id,
        geom = EXCLUDED.geom,
        speed = EXCLUDED.speed,
        heading = EXCLUDED.heading,
        "timestamp" = EXCLUDED."timestamp",
        updated_at = EXCLUDED.updated_at
    WHERE EXCLUDED."timestamp" > latest_locations."timestamp";
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_locations_update_latest
AFTER INSERT ON locations
FOR EACH ROW EXECUTE FUNCTION update_latest_location();

-- ====================================================================
-- EVENTOS TELEMÁTICOS (PARTICIONADO)
-- ====================================================================
CREATE TABLE telematics_events (
    id UUID DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    shift_id UUID REFERENCES shifts(id) ON DELETE SET NULL,
    type telematics_event_type NOT NULL,
    value NUMERIC,
    geom GEOGRAPHY(Point, 4326),
    created_at TIMESTAMP DEFAULT now(),
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE INDEX idx_telematics_unit_time ON telematics_events(unit_id, created_at DESC);
CREATE INDEX idx_telematics_base_time ON telematics_events(base_id, created_at DESC);
CREATE INDEX idx_telematics_base_unit_time ON telematics_events(base_id, unit_id, created_at DESC);

-- ====================================================================
-- SISTEMA DE COMBUSTIBLE AVANZADO
-- ====================================================================
CREATE TABLE fuel_catalog (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(50) NOT NULL,
    fuel_type fuel_type NOT NULL,
    unit fuel_unit NOT NULL,
    active BOOLEAN DEFAULT TRUE,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE TABLE fuel_loads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    fuel_id UUID REFERENCES fuel_catalog(id),
    quantity NUMERIC NOT NULL,
    price_per_unit NUMERIC NOT NULL,
    total_cost NUMERIC GENERATED ALWAYS AS (quantity * price_per_unit) STORED,
    odometer_at_load NUMERIC,          -- odómetro al momento de la carga
    station_name VARCHAR(200),         -- gasolinera / proveedor
    load_date TIMESTAMP DEFAULT now(), -- fecha real de la carga
    operator_id UUID REFERENCES operators(id) ON DELETE SET NULL,
    notes TEXT,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_fuel_loads_updated
BEFORE UPDATE ON fuel_loads
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_fuel_loads_unit ON fuel_loads(unit_id, load_date DESC);

-- ====================================================================
-- MANTENIMIENTOS
-- ====================================================================
CREATE TABLE maintenance (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    type maintenance_type NOT NULL,
    description TEXT,
    cost NUMERIC NOT NULL DEFAULT 0,
    vendor VARCHAR(200),               -- proveedor / taller
    invoice_number VARCHAR(100),
    odometer_at_service NUMERIC,       -- odómetro al momento del servicio
    scheduled_date DATE,               -- fecha programada
    completed_at TIMESTAMP,            -- fecha real de finalización
    next_service_date DATE,            -- próximo mantenimiento por fecha
    next_service_odometer NUMERIC,     -- próximo mantenimiento por km
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_maintenance_updated
BEFORE UPDATE ON maintenance
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_maintenance_unit ON maintenance(unit_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX idx_maintenance_scheduled ON maintenance(scheduled_date) WHERE completed_at IS NULL AND deleted_at IS NULL;

-- ====================================================================
-- INCIDENTES
-- ====================================================================
CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    operator_id UUID REFERENCES operators(id) ON DELETE SET NULL,
    type incident_type NOT NULL,
    status incident_status DEFAULT 'open',
    description TEXT,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_incidents_updated
BEFORE UPDATE ON incidents
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ====================================================================
-- MOTOR DE ALERTAS
-- ====================================================================
CREATE TABLE alert_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    event_type VARCHAR(50),
    condition JSONB NOT NULL,
    active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT now(),
    CONSTRAINT alert_rules_condition_valid CHECK (
        condition ? 'type' AND
        condition->>'type' IN ('overspeed', 'harsh_brake', 'geofence', 'idle', 'out_of_route')
    )
);

CREATE INDEX idx_alert_rules_condition ON alert_rules USING GIN (condition);

CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    rule_id UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
    message TEXT NOT NULL,
    read BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_alerts_base_read ON alerts(base_id, read, created_at DESC);

-- ====================================================================
-- SISTEMA DE CHECKLIST DIGITAL
-- ====================================================================
CREATE TABLE checklists (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE TABLE checklist_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    checklist_id UUID REFERENCES checklists(id) ON DELETE CASCADE,
    question TEXT NOT NULL,
    required BOOLEAN DEFAULT TRUE,
    display_order INTEGER
);

CREATE TABLE checklist_responses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    checklist_id UUID REFERENCES checklists(id) ON DELETE CASCADE,
    operator_id UUID REFERENCES operators(id) ON DELETE CASCADE,
    shift_id UUID REFERENCES shifts(id) ON DELETE CASCADE,
    responses JSONB NOT NULL,
    created_at TIMESTAMP DEFAULT now(),
    CONSTRAINT checklist_responses_responses_valid CHECK (jsonb_typeof(responses) = 'object')
);

CREATE INDEX idx_checklist_responses_lookup ON checklist_responses (operator_id, checklist_id, created_at DESC);

-- ====================================================================
-- GEOFENCING
-- ====================================================================
CREATE TABLE geofences (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    polygon JSONB NOT NULL,
    polygon_geom GEOMETRY(Polygon, 4326) NOT NULL,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    CONSTRAINT geofences_polygon_valid CHECK (
        jsonb_typeof(polygon) = 'object' AND
        polygon->>'type' = 'Polygon' AND
        jsonb_array_length(polygon->'coordinates') > 0
    )
);

CREATE INDEX idx_geofences_geom ON geofences USING GIST (polygon_geom);

CREATE TABLE geofence_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    geofence_id UUID REFERENCES geofences(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    event_type geofence_event_type NOT NULL,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_geofence_events_unit ON geofence_events(unit_id, created_at DESC);

-- ====================================================================
-- DISPONIBILIDAD DE UNIDADES (DOWNTIME)
-- ====================================================================
CREATE TABLE unit_downtime (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    reason VARCHAR(150) NOT NULL,
    start_time TIMESTAMP NOT NULL,
    end_time TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    CHECK (end_time IS NULL OR end_time > start_time)
);

CREATE INDEX idx_unit_downtime_unit_active ON unit_downtime(unit_id, start_time) WHERE end_time IS NULL;

-- ====================================================================
-- FINANZAS
-- ====================================================================
CREATE TABLE revenues (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE SET NULL,
    operator_id UUID REFERENCES operators(id) ON DELETE SET NULL,
    route_id UUID REFERENCES routes(id) ON DELETE SET NULL,
    category revenue_category DEFAULT 'ticket',
    amount NUMERIC NOT NULL,
    description TEXT,
    revenue_date DATE NOT NULL DEFAULT CURRENT_DATE,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_revenues_updated
BEFORE UPDATE ON revenues
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_revenues_base_date ON revenues(base_id, revenue_date DESC) WHERE deleted_at IS NULL;

CREATE TABLE expenses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE SET NULL,
    operator_id UUID REFERENCES operators(id) ON DELETE SET NULL,
    category expense_category DEFAULT 'other',
    amount NUMERIC NOT NULL,
    description TEXT,
    expense_date DATE NOT NULL DEFAULT CURRENT_DATE,
    receipt_url TEXT,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_expenses_updated
BEFORE UPDATE ON expenses
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_expenses_base_date ON expenses(base_id, expense_date DESC) WHERE deleted_at IS NULL;

-- ====================================================================
-- KPIS AVANZADOS
-- ====================================================================
CREATE TABLE kpis (
    id BIGSERIAL PRIMARY KEY,
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID REFERENCES units(id) ON DELETE CASCADE,
    operator_id UUID REFERENCES operators(id) ON DELETE CASCADE,
    route_id UUID REFERENCES routes(id) ON DELETE CASCADE,
    date DATE NOT NULL,
    total_revenue NUMERIC DEFAULT 0,
    total_expenses NUMERIC DEFAULT 0,
    total_km NUMERIC DEFAULT 0,
    total_fuel_consumed NUMERIC DEFAULT 0,
    total_idle_time INTERVAL,
    total_incidents INTEGER DEFAULT 0,
    efficiency NUMERIC GENERATED ALWAYS AS (
        CASE WHEN total_expenses > 0 THEN total_revenue / total_expenses ELSE NULL END
    ) STORED,
    cost_per_km NUMERIC GENERATED ALWAYS AS (
        CASE WHEN total_km > 0 THEN total_expenses / total_km ELSE NULL END
    ) STORED,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_kpis_base_date ON kpis(base_id, date);
CREATE INDEX idx_kpis_unit_date ON kpis(unit_id, date);

-- Tabla para KPIs diarios incrementales
CREATE TABLE kpis_daily (
    base_id UUID NOT NULL,
    unit_id UUID NOT NULL,
    date DATE NOT NULL,
    total_km NUMERIC DEFAULT 0,
    total_fuel NUMERIC DEFAULT 0,
    total_incidents INTEGER DEFAULT 0,
    PRIMARY KEY (base_id, unit_id, date)
);

-- Trigger para acumular km en kpis_daily
CREATE OR REPLACE FUNCTION update_kpis_on_location()
RETURNS TRIGGER AS $$
DECLARE
    prev_loc RECORD;
    distance_km NUMERIC;
BEGIN
    SELECT geom, "timestamp" INTO prev_loc
    FROM locations
    WHERE unit_id = NEW.unit_id
      AND "timestamp" < NEW."timestamp"
      AND date("timestamp") = date(NEW."timestamp")
    ORDER BY "timestamp" DESC
    LIMIT 1;

    IF prev_loc.geom IS NOT NULL THEN
        distance_km := ST_Distance(prev_loc.geom, NEW.geom) / 1000;
        IF distance_km > 0 THEN
            INSERT INTO kpis_daily (base_id, unit_id, date, total_km)
            VALUES (NEW.base_id, NEW.unit_id, date(NEW."timestamp"), distance_km)
            ON CONFLICT (base_id, unit_id, date)
            DO UPDATE SET total_km = kpis_daily.total_km + EXCLUDED.total_km;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_locations_kpis
AFTER INSERT ON locations
FOR EACH ROW EXECUTE FUNCTION update_kpis_on_location();

-- ====================================================================
-- FACTURACIÓN SAAS
-- ====================================================================
CREATE TABLE plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,
    price NUMERIC NOT NULL,
    billing_period billing_period DEFAULT 'monthly',
    currency VARCHAR(3) DEFAULT 'MXN',
    max_units INTEGER,
    max_users INTEGER,
    max_operators INTEGER,
    features JSONB DEFAULT '{}',       -- {"telemetry": true, "geofences": 10, "api_access": false}
    trial_days INTEGER DEFAULT 0,
    description TEXT,
    sort_order INTEGER DEFAULT 0,
    is_public BOOLEAN DEFAULT TRUE,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_plans_updated
BEFORE UPDATE ON plans
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    plan_id UUID REFERENCES plans(id),
    start_date DATE NOT NULL,
    end_date DATE,
    status subscription_status DEFAULT 'active',
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_subscriptions_updated
BEFORE UPDATE ON subscriptions
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE invoices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    amount NUMERIC NOT NULL,
    status invoice_status DEFAULT 'pending',
    due_date DATE,
    paid_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_invoices_updated
BEFORE UPDATE ON invoices
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ====================================================================
-- CONFIGURACIÓN Y FEATURE FLAGS
-- ====================================================================
CREATE TABLE settings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    key VARCHAR(100) NOT NULL,
    value JSONB NOT NULL,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now(),
    UNIQUE(base_id, key)
);

CREATE TABLE feature_flags (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    default_enabled BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT now()
);

CREATE TABLE base_features (
    base_id UUID REFERENCES bases(id) ON DELETE CASCADE,
    feature_id UUID REFERENCES feature_flags(id) ON DELETE CASCADE,
    enabled BOOLEAN DEFAULT FALSE,
    PRIMARY KEY (base_id, feature_id)
);

-- ====================================================================
-- AUDITORÍA (PARTICIONADO)
-- ====================================================================
CREATE TABLE audit_log (
    id BIGSERIAL,
    base_id UUID REFERENCES bases(id) ON DELETE SET NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    record_id UUID,
    old_data JSONB,
    new_data JSONB,
    created_at TIMESTAMP DEFAULT now(),
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE INDEX idx_audit_log_base ON audit_log(base_id, created_at DESC);
CREATE INDEX idx_audit_log_base_action ON audit_log(base_id, action, created_at DESC);

-- ====================================================================
-- HISTORIAL DE ESTADOS (EVENT SOURCING LIGERO)
-- ====================================================================
CREATE TABLE unit_status_history (
    id BIGSERIAL PRIMARY KEY,
    unit_id UUID NOT NULL REFERENCES units(id) ON DELETE CASCADE,
    status unit_status NOT NULL,
    changed_at TIMESTAMP NOT NULL DEFAULT now(),
    changed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reason TEXT
);

CREATE INDEX idx_unit_status_history_unit ON unit_status_history(unit_id, changed_at DESC);

CREATE TABLE operator_status_history (
    id BIGSERIAL PRIMARY KEY,
    operator_id UUID NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    status general_status NOT NULL,
    changed_at TIMESTAMP NOT NULL DEFAULT now(),
    changed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reason TEXT
);

CREATE TABLE unit_route_history (
    id BIGSERIAL PRIMARY KEY,
    unit_id UUID NOT NULL REFERENCES units(id) ON DELETE CASCADE,
    route_id UUID REFERENCES routes(id) ON DELETE SET NULL,
    assigned_at TIMESTAMP NOT NULL DEFAULT now(),
    assigned_by UUID REFERENCES users(id) ON DELETE SET NULL
);

-- Triggers para historial
CREATE OR REPLACE FUNCTION log_unit_status_change()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO unit_status_history (unit_id, status, changed_by, reason)
        VALUES (NEW.id, NEW.status, current_setting('app.current_user_id')::UUID, 'cambio automático');
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_units_status_change
AFTER UPDATE ON units
FOR EACH ROW EXECUTE FUNCTION log_unit_status_change();

CREATE OR REPLACE FUNCTION log_operator_status_change()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.status IS DISTINCT FROM NEW.status THEN
        INSERT INTO operator_status_history (operator_id, status, changed_by, reason)
        VALUES (NEW.id, NEW.status, current_setting('app.current_user_id')::UUID, 'cambio automático');
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_operators_status_change
AFTER UPDATE ON operators
FOR EACH ROW EXECUTE FUNCTION log_operator_status_change();

CREATE OR REPLACE FUNCTION log_unit_route_change()
RETURNS TRIGGER AS $$
BEGIN
    IF OLD.route_id IS DISTINCT FROM NEW.route_id THEN
        INSERT INTO unit_route_history (unit_id, route_id, assigned_by)
        VALUES (NEW.id, NEW.route_id, current_setting('app.current_user_id')::UUID);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_units_route_change
AFTER UPDATE ON units
FOR EACH ROW EXECUTE FUNCTION log_unit_route_change();

-- ====================================================================
-- AUTO-PARTITIONING CON pg_partman (OPCIONAL)
-- ====================================================================
-- Si pg_partman está instalado, configuramos particiones automáticas
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_partman') THEN
        -- Configurar particiones mensuales para locations
        PERFORM partman.create_parent(
            p_parent_table := 'public.locations',
            p_control := 'timestamp',
            p_type := 'native',
            p_interval := '1 month',
            p_premake := 3
        );
        UPDATE partman.part_config 
        SET infinite_time_partitions = true,
            retention = '3 months',
            retention_keep_table = false
        WHERE parent_table = 'public.locations';

        -- Telematics events
        PERFORM partman.create_parent(
            p_parent_table := 'public.telematics_events',
            p_control := 'created_at',
            p_type := 'native',
            p_interval := '1 month',
            p_premake := 3
        );
        UPDATE partman.part_config 
        SET infinite_time_partitions = true,
            retention = '3 months',
            retention_keep_table = false
        WHERE parent_table = 'public.telematics_events';

        -- Audit log
        PERFORM partman.create_parent(
            p_parent_table := 'public.audit_log',
            p_control := 'created_at',
            p_type := 'native',
            p_interval := '1 month',
            p_premake := 3
        );
        UPDATE partman.part_config 
        SET infinite_time_partitions = true,
            retention = '6 months',
            retention_keep_table = false
        WHERE parent_table = 'public.audit_log';
    END IF;
END;
$$;

-- ====================================================================
-- FUNCIÓN DE RESPALDO PARA CREAR PARTICIÓN MANUAL (SI NO HAY pg_partman)
-- ====================================================================
CREATE OR REPLACE FUNCTION create_monthly_partition_if_not_exists()
RETURNS void AS $$
DECLARE
    start_date date;
    end_date date;
    partition_name text;
    table_name text;
BEGIN
    FOR table_name IN (SELECT unnest(ARRAY['locations', 'telematics_events', 'audit_log']))
    LOOP
        FOR i IN 0..1 LOOP
            start_date := date_trunc('month', current_date + (i || ' months')::interval)::date;
            end_date := (start_date + interval '1 month')::date;
            partition_name := table_name || '_' || to_char(start_date, 'YYYY_MM');
            
            EXECUTE format('
                CREATE TABLE IF NOT EXISTS %I PARTITION OF %I
                FOR VALUES FROM (%L) TO (%L)',
                partition_name, table_name, start_date, end_date
            );
        END LOOP;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- ====================================================================
-- TOKENS DE RESTABLECIMIENTO DE CONTRASEÑA
-- ====================================================================
CREATE TABLE password_reset_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,            -- hash SHA-256 del token enviado por email
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_password_reset_active ON password_reset_tokens(token_hash) WHERE used_at IS NULL;

-- ====================================================================
-- SISTEMA DE NOTIFICACIONES
-- ====================================================================
CREATE TABLE notifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type notification_type NOT NULL,
    title VARCHAR(200) NOT NULL,
    body TEXT,
    data JSONB,                          -- payload adicional (unit_id, alert_id, etc.)
    channel notification_channel DEFAULT 'in_app',
    read_at TIMESTAMP,
    sent_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_notifications_user_unread ON notifications(user_id, created_at DESC) WHERE read_at IS NULL;
CREATE INDEX idx_notifications_base ON notifications(base_id, created_at DESC);

-- Preferencias de notificación por usuario
CREATE TABLE notification_preferences (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    notification_type notification_type NOT NULL,
    channel notification_channel NOT NULL,
    enabled BOOLEAN DEFAULT TRUE,
    UNIQUE(user_id, notification_type, channel)
);

-- ====================================================================
-- ARCHIVOS ADJUNTOS (STORAGE GENÉRICO)
-- ====================================================================
CREATE TABLE attachments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    uploaded_by UUID REFERENCES users(id) ON DELETE SET NULL,
    entity_table VARCHAR(100) NOT NULL,  -- 'units', 'operators', 'maintenance', etc.
    entity_id UUID NOT NULL,
    category attachment_category DEFAULT 'document',
    file_name VARCHAR(300) NOT NULL,
    file_url TEXT NOT NULL,              -- URL en S3 / cloud storage
    file_size INTEGER,                   -- bytes
    mime_type VARCHAR(100),
    description TEXT,
    deleted_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE INDEX idx_attachments_entity ON attachments(entity_table, entity_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_attachments_base ON attachments(base_id, created_at DESC) WHERE deleted_at IS NULL;

-- ====================================================================
-- VIAJES / TRAYECTOS (AGRUPACIÓN DE LOCALIZACIONES)
-- ====================================================================
CREATE TABLE trips (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    unit_id UUID NOT NULL REFERENCES units(id) ON DELETE CASCADE,
    operator_id UUID REFERENCES operators(id) ON DELETE SET NULL,
    shift_id UUID REFERENCES shifts(id) ON DELETE SET NULL,
    route_id UUID REFERENCES routes(id) ON DELETE SET NULL,
    status trip_status DEFAULT 'in_progress',
    start_time TIMESTAMP NOT NULL,
    end_time TIMESTAMP,
    start_odometer NUMERIC,
    end_odometer NUMERIC,
    distance_km NUMERIC,                 -- calculado al finalizar
    max_speed NUMERIC,
    avg_speed NUMERIC,
    idle_time INTERVAL,
    fuel_consumed NUMERIC,
    passengers INTEGER,
    notes TEXT,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_trips_updated
BEFORE UPDATE ON trips
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_trips_unit ON trips(unit_id, start_time DESC);
CREATE INDEX idx_trips_base ON trips(base_id, start_time DESC);
CREATE INDEX idx_trips_active ON trips(unit_id) WHERE status = 'in_progress';

-- ====================================================================
-- PUNTUACIÓN DE CONDUCTORES (DRIVER SCORING)
-- ====================================================================
CREATE TABLE driver_scores (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    operator_id UUID NOT NULL REFERENCES operators(id) ON DELETE CASCADE,
    period_start DATE NOT NULL,
    period_end DATE NOT NULL,
    overall_score NUMERIC(5,2),          -- 0.00 - 100.00
    speed_score NUMERIC(5,2),
    braking_score NUMERIC(5,2),
    acceleration_score NUMERIC(5,2),
    idle_score NUMERIC(5,2),
    total_km NUMERIC,
    total_trips INTEGER,
    total_events INTEGER,                -- eventos telemáticos negativos
    created_at TIMESTAMP DEFAULT now(),
    UNIQUE(operator_id, period_start, period_end)
);

CREATE INDEX idx_driver_scores_operator ON driver_scores(operator_id, period_start DESC);

-- ====================================================================
-- WEBHOOKS (INTEGRACIONES EXTERNAS)
-- ====================================================================
CREATE TABLE webhooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    secret TEXT,                          -- secreto para firma HMAC
    events TEXT[] NOT NULL,              -- {'alert.created','geofence.entry','trip.completed'}
    active BOOLEAN DEFAULT TRUE,
    last_triggered_at TIMESTAMP,
    last_status_code INTEGER,
    failure_count INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT now(),
    updated_at TIMESTAMP DEFAULT now()
);

CREATE TRIGGER trg_webhooks_updated
BEFORE UPDATE ON webhooks
FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_webhooks_base ON webhooks(base_id) WHERE active = TRUE;

-- ====================================================================
-- API KEYS (ACCESO PROGRAMÁTICO)
-- ====================================================================
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    base_id UUID NOT NULL REFERENCES bases(id) ON DELETE CASCADE,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    key_hash TEXT NOT NULL,              -- hash SHA-256; el key real solo se muestra una vez
    key_prefix VARCHAR(8) NOT NULL,     -- primeros 8 chars para identificación visual
    scopes TEXT[] DEFAULT '{}',         -- {'read:units','read:locations','write:commands'}
    last_used_at TIMESTAMP,
    expires_at TIMESTAMP,
    revoked_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT now()
);

CREATE UNIQUE INDEX idx_api_keys_hash ON api_keys(key_hash) WHERE revoked_at IS NULL;
CREATE INDEX idx_api_keys_base ON api_keys(base_id) WHERE revoked_at IS NULL;

-- ====================================================================
-- VISTAS ACTIVE_* (SOFT DELETE FUERTE)
-- ====================================================================
CREATE VIEW active_bases AS SELECT * FROM bases WHERE deleted_at IS NULL;
CREATE VIEW active_users AS SELECT * FROM users WHERE deleted_at IS NULL;
CREATE VIEW active_operators AS SELECT * FROM operators WHERE deleted_at IS NULL;
CREATE VIEW active_routes AS SELECT * FROM routes WHERE deleted_at IS NULL;
CREATE VIEW active_stops AS SELECT * FROM stops WHERE deleted_at IS NULL;
CREATE VIEW active_units AS SELECT * FROM units WHERE deleted_at IS NULL;
CREATE VIEW active_schedules AS SELECT * FROM schedules WHERE deleted_at IS NULL;
CREATE VIEW active_shifts AS SELECT * FROM shifts WHERE deleted_at IS NULL;
CREATE VIEW active_fuel_catalog AS SELECT * FROM fuel_catalog WHERE deleted_at IS NULL;
CREATE VIEW active_checklists AS SELECT * FROM checklists WHERE deleted_at IS NULL;
CREATE VIEW active_geofences AS SELECT * FROM geofences WHERE deleted_at IS NULL;
CREATE VIEW active_plans AS SELECT * FROM plans WHERE deleted_at IS NULL;
CREATE VIEW active_unit_owners AS SELECT * FROM unit_owners WHERE deleted_at IS NULL;
CREATE VIEW active_gps_devices AS SELECT * FROM gps_devices WHERE deleted_at IS NULL;
CREATE VIEW active_attachments AS SELECT * FROM attachments WHERE deleted_at IS NULL;
CREATE VIEW pending_change_requests AS SELECT * FROM change_requests WHERE status = 'pending';
CREATE VIEW pending_gps_commands AS SELECT * FROM gps_commands WHERE status = 'pending';
CREATE VIEW active_trips AS SELECT * FROM trips WHERE status = 'in_progress';
CREATE VIEW active_webhooks AS SELECT * FROM webhooks WHERE active = TRUE;
CREATE VIEW active_api_keys AS SELECT * FROM api_keys WHERE revoked_at IS NULL;
CREATE VIEW unread_notifications AS SELECT * FROM notifications WHERE read_at IS NULL;

-- ====================================================================
-- POLÍTICAS RLS (MULTI-TENANCY Y SOFT DELETE)
-- ====================================================================
-- Habilitar RLS en todas las tablas con base_id
DO $$
DECLARE
    tbl text;
BEGIN
    FOR tbl IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public'
          AND EXISTS (
              SELECT 1 FROM information_schema.columns
              WHERE table_schema = 'public'
                AND table_name = tablename
                AND column_name = 'base_id'
          )
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('
            CREATE POLICY tenant_isolation_%I ON %I
                USING (base_id = get_current_base_id());
        ', tbl, tbl);
    END LOOP;
END;
$$;

-- Políticas de soft delete (excluir registros borrados)
DO $$
DECLARE
    tbl text;
BEGIN
    FOR tbl IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'public'
          AND EXISTS (
              SELECT 1 FROM information_schema.columns
              WHERE table_schema = 'public'
                AND table_name = tablename
                AND column_name = 'deleted_at'
          )
    LOOP
        EXECUTE format('
            CREATE POLICY soft_delete_%I ON %I
                USING (deleted_at IS NULL);
        ', tbl, tbl);
    END LOOP;
END;
$$;

-- ====================================================================
-- ÍNDICES ADICIONALES (algunos ya creados, pero se refuerzan)
-- ====================================================================
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_schedules_base_dates ON schedules(base_id, planned_start, planned_end) WHERE deleted_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_shifts_base_dates ON shifts(base_id, date, start_time) WHERE deleted_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_units_base ON units(base_id) WHERE deleted_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_units_vin ON units(vin) WHERE vin IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_units_plates ON units(plates) WHERE deleted_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_users_base ON users(base_id) WHERE deleted_at IS NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_incidents_base ON incidents(base_id, created_at DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_incidents_unit ON incidents(unit_id, created_at DESC);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_routes_base ON routes(base_id) WHERE deleted_at IS NULL;

-- ====================================================================
-- FIN DEL SCRIPT
-- ====================================================================